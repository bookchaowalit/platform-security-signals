"""SPEC-001 rules SIG-00..SIG-07 and the open/resolve engine (AC1-AC7, AC9)."""

import json
import unittest

from security_signals.engine import process_source, source_failed
from security_signals.model import SelfIPs
from security_signals.rules import QUIET_MIN_DAYS
from security_signals.store import State

from .helpers import access, b, fw, gw, http, idp, site


def run(state, source, buckets, baseline=False):
    """buckets: {n: rows}; returns (opened ids, resolved ids)."""
    opened, resolved = process_source(state, source, {b(n): rows for n, rows in buckets.items()}, baseline=baseline)
    return sorted(s["id"] for s in opened), sorted(s["id"] for s in resolved)


class SelfTraffic(unittest.TestCase):  # AC1
    def test_cidr_and_single_addresses(self):
        own = SelfIPs(["192.0.2.0/24", "2001:db8::/32"], ["198.51.100.10"])
        self.assertTrue(own.contains("192.0.2.200"))
        self.assertTrue(own.contains("2001:db8::1"))
        self.assertTrue(own.contains("198.51.100.10"))
        self.assertFalse(own.contains("198.51.100.11"))
        self.assertFalse(own.contains("not-an-ip"))

    def test_self_rows_are_dropped_before_rules(self):
        from security_signals.model import drop_self

        own = SelfIPs(["203.0.113.0/24"], [])
        rows = [http(ip="203.0.113.9", count=99), http(ip="198.51.100.1", count=1)]
        self.assertEqual([r["ip"] for r in drop_self(rows, own)], ["198.51.100.1"])


class Sig01AuthSpike(unittest.TestCase):  # AC2
    def test_needs_absolute_and_relative_threshold(self):
        s = State.new()
        # steady 20 failures per bucket for 8 buckets: mean 20, so 60 (< 5x) must not open
        run(s, "gw", {n: [gw(count=20)] for n in range(8)})
        self.assertEqual(run(s, "gw", {8: [gw(count=60)]})[0], [])
        # 49 failures on a quiet system: above 5x mean but below 50
        self.assertEqual(run(s, "gw", {9: [gw(system="diary", count=49)]})[0], [])
        opened, _ = run(s, "gw", {10: [gw(system="diary", count=50)]})
        self.assertEqual(opened, ["SIG-01:diary"])

    def test_403_counts_and_404_does_not(self):
        s = State.new()
        self.assertEqual(run(s, "gw", {0: [gw(status=404, count=500)]})[0], [])
        self.assertEqual(run(s, "gw", {1: [gw(status=403, count=30), gw(status=401, count=30)]})[0], ["SIG-01:habits"])

    def test_resolves_after_four_quiet_buckets(self):
        s = State.new()
        run(s, "gw", {0: [gw(count=80)]})
        self.assertEqual(run(s, "gw", {1: [], 2: [], 3: []})[1], [])
        self.assertEqual(run(s, "gw", {4: []})[1], ["SIG-01:habits"])


class Sig02BruteForce(unittest.TestCase):  # AC3
    def test_thirty_401_within_an_hour_opens_once(self):
        s = State.new()
        opened, _ = run(s, "http", {0: [http(count=10)], 1: [http(count=10)], 2: [http(count=10)]})
        self.assertEqual(opened, ["SIG-02:h20301139"])
        self.assertEqual(run(s, "http", {3: [http(count=10)]})[0], [])  # same attacker, no re-alert

    def test_counts_outside_the_hour_do_not_add_up(self):
        s = State.new()
        self.assertEqual(run(s, "http", {0: [http(count=20)], 4: [http(count=20)]})[0], [])

    def test_429_and_401_are_separate_counts(self):
        s = State.new()
        self.assertEqual(run(s, "http", {0: [http(status=401, count=20), http(status=429, count=20)]})[0], [])
        self.assertEqual(run(s, "http", {1: [http(status=429, count=10)]})[0], ["SIG-02:h20301139"])

    def test_opened_signal_carries_the_raw_ip_but_state_does_not(self):
        s = State.new()
        opened, _ = process_source(s, "http", {b(0): [http(count=40)]})
        self.assertEqual(opened[0]["ip"], "203.0.113.9")
        self.assertNotIn("203.0.113.9", s.dump())


class Sig03Scanning(unittest.TestCase):  # AC4
    def test_surge_opens_on_the_zone(self):
        s = State.new()
        run(s, "fw", {0: [fw(count=10)]}, baseline=True)
        opened, _ = run(s, "fw", {1: [fw(count=250)]})
        self.assertEqual(opened, ["SIG-03:zone"])

    def test_new_host_opens_even_below_threshold(self):
        s = State.new()
        run(s, "fw", {0: [fw(host="a.example.com")]}, baseline=True)
        self.assertEqual(run(s, "fw", {1: [fw(host="a.example.com", count=5)]})[0], [])
        self.assertEqual(run(s, "fw", {2: [fw(host="b.example.com")]})[0], ["SIG-03:b.example.com"])

    def test_skip_and_log_actions_are_not_blocks(self):
        s = State.new()
        self.assertEqual(run(s, "fw", {0: [fw(action="skip", count=500), fw(action="log", count=500)]})[0], [])


class Sig04AccessOrigin(unittest.TestCase):  # AC5
    def test_new_country_success_opens_failure_does_not(self):
        s = State.new()
        run(s, "access", {0: [access()]}, baseline=True)
        self.assertEqual(run(s, "access", {1: [access(success=False, country="RU")]})[0], [])
        self.assertEqual(run(s, "access", {2: [access(country="RU")]})[0], ["SIG-04:country:RU"])

    def test_new_device_opens(self):
        s = State.new()
        run(s, "access", {0: [access()]}, baseline=True)
        self.assertEqual(run(s, "access", {1: [access(device="dev-2")]})[0], ["SIG-04:device:dev-2"])

    def test_seen_older_than_30_days_counts_as_new_even_before_trim(self):  # review P2
        s = State.new()
        run(s, "access", {0: [access(country="RU")]}, baseline=True)
        self.assertEqual(
            run(s, "access", {31 * 96: [access(country="RU")]})[0], ["SIG-04:country:RU", "SIG-04:device:dev-1"]
        )

    def test_ack_resolves(self):
        s = State.new()
        run(s, "access", {0: [access()]}, baseline=True)
        run(s, "access", {1: [access(country="RU")]})
        s.acks.append("SIG-04:country:RU")
        self.assertEqual(run(s, "access", {2: []})[1], ["SIG-04:country:RU"])


class Sig05Bypass(unittest.TestCase):
    def test_enforce_bypass_is_high_report_bypass_is_medium(self):
        s = State.new()
        opened, _ = process_source(
            s,
            "bypass",
            {
                b(0): [
                    {"system": "diary", "mode": "enforce", "count": 1},
                    {"system": "goals", "mode": "report", "count": 2},
                ]
            },
        )
        self.assertEqual({o["id"]: o["severity"] for o in opened}, {"SIG-05:diary": "high", "SIG-05:goals": "medium"})


class Sig06Identity(unittest.TestCase):
    def test_failure_surge(self):
        s = State.new()
        self.assertEqual(run(s, "idp", {0: [idp(reason="invalid_client", client="x", count=19)]})[0], [])
        self.assertEqual(
            run(s, "idp", {1: [idp(reason="invalid_client", client="x", count=20)]})[0], ["SIG-06:identity"]
        )

    def test_known_client_failing_is_new_signal_random_ids_are_not(self):
        s = State.new()
        run(s, "idp", {0: [idp(client="c-1")]}, baseline=True)
        self.assertEqual(run(s, "idp", {1: [idp(reason="invalid_client", client="random")]})[0], [])
        self.assertEqual(run(s, "idp", {2: [idp(reason="invalid_grant", client="c-2")]})[0], ["SIG-06:client:c-2"])


class Sig07Silent(unittest.TestCase):  # AC6
    def test_failed_source_keeps_its_signals_and_opens_sig07(self):
        s = State.new()
        run(s, "gw", {0: [gw(count=80)]})
        opened = source_failed(s, "gw", b(10), "HTTPError")
        self.assertEqual([o["id"] for o in opened], ["SIG-07:gw"])
        self.assertIn("SIG-01:habits", s.signals)  # not resolved by a failed pull
        self.assertEqual(source_failed(s, "gw", b(11), "HTTPError"), [])  # no re-alert
        _, resolved = run(s, "gw", {1: []})
        self.assertIn("SIG-07:gw", resolved)

    def busy_days(self, days):
        """`days` days where the first hour has rows, then the rest of each day empty."""
        s, day = State.new(), 96
        for d in range(days):
            run(s, "fw", {d * day + n: [fw(action="skip")] for n in range(0, 4)}, baseline=True)
            run(s, "fw", {d * day + n: [] for n in range(4, day)}, baseline=True)
        return s, days * day

    def test_source_gone_quiet_against_its_own_history(self):
        s, today = self.busy_days(QUIET_MIN_DAYS)
        opened, _ = run(s, "fw", {n: [] for n in range(today, today + 24)})
        self.assertEqual(opened, ["SIG-07:fw"])
        self.assertEqual(s.signals["SIG-07:fw"]["detail"], "fw ไม่มีข้อมูลเกิน 6 ชม.")

    def test_a_silence_ends_only_when_rows_come_back(self):  # security review on 8fa3461
        s, today = self.busy_days(QUIET_MIN_DAYS)
        run(s, "fw", {n: [] for n in range(today, today + 24)})
        self.assertIn("SIG-07:fw", s.signals)
        # A cut bucket makes the 6 h window unjudgeable, then a complete empty hour: still silent.
        process_source(s, "fw", {b(today + 24): []}, partial={b(today + 24)})
        _, resolved = run(s, "fw", {n: [] for n in range(today + 25, today + 29)})
        self.assertNotIn("SIG-07:fw", resolved)
        _, resolved = run(s, "fw", {today + 29: [fw(action="skip")]})
        self.assertIn("SIG-07:fw", resolved)

    def test_a_silence_merged_into_a_failed_pull_still_needs_rows(self):  # security review on 54223ca
        s, today = self.busy_days(QUIET_MIN_DAYS)
        source_failed(s, "fw", b(today), "HTTPError")
        run(s, "fw", {n: [] for n in range(today + 1, today + 25)})  # then 6 h of silence
        self.assertEqual(s.signals["SIG-07:fw"]["cause"], "quiet")
        process_source(s, "fw", {b(today + 25): []}, partial={b(today + 25)})  # 6 h window now unjudgeable
        _, resolved = run(s, "fw", {n: [] for n in range(today + 26, today + 30)})
        self.assertNotIn("SIG-07:fw", resolved)

    def test_a_signal_without_a_cause_fails_closed(self):
        s, today = self.busy_days(QUIET_MIN_DAYS)
        run(s, "fw", {n: [] for n in range(today, today + 24)})
        s.signals["SIG-07:fw"].pop("cause")  # stored before causes existed
        process_source(s, "fw", {b(today + 24): []}, partial={b(today + 24)})
        _, resolved = run(s, "fw", {n: [] for n in range(today + 25, today + 29)})
        self.assertNotIn("SIG-07:fw", resolved)

    def test_an_empty_hour_of_firewall_events_is_not_quiet(self):  # live 2026-11-16: flapped every hour or two
        s, today = self.busy_days(QUIET_MIN_DAYS)
        run(s, "fw", {today: [fw(action="skip")]})  # a burst, then under 6 h of silence
        opened, _ = run(s, "fw", {n: [] for n in range(today + 1, today + 24)})
        self.assertEqual(opened, [])

    def test_a_sparse_source_is_not_quiet(self):  # live 2026-11-12/13: fw flapped open/resolved ~10 times
        s, today = self.busy_days(QUIET_MIN_DAYS - 1)
        opened, _ = run(s, "fw", {n: [] for n in range(today, today + 24)})
        self.assertEqual(opened, [])


class Sig06EmptyHash(unittest.TestCase):  # review P2 on 8930831
    def test_token_exchange_failures_count_in_the_surge_but_are_not_a_new_client(self):
        s = State.new()
        opened, _ = process_source(s, "idp", {b(0): [idp(client="", reason="invalid_grant")]})
        self.assertEqual(opened, [])
        self.assertNotIn("idp_client", s.seen)
        opened, _ = process_source(s, "idp", {b(1): [idp(client="", reason="invalid_grant", count=25)]})
        self.assertEqual([o["id"] for o in opened], ["SIG-06:identity"])


class Partial(unittest.TestCase):
    def test_partial_buckets_open_but_never_resolve(self):
        s = State.new()
        process_source(s, "gw", {b(0): [gw(count=80)]})
        opened, resolved = process_source(s, "gw", {b(n): [] for n in range(1, 9)}, partial={b(n) for n in range(1, 9)})
        self.assertEqual(resolved, [])
        opened, _ = process_source(s, "gw", {b(9): [gw(system="diary", count=60)]}, partial={b(9)})
        self.assertEqual([o["id"] for o in opened], ["SIG-01:diary"])
        # the hold counts from the last cut bucket: 3 clean buckets later it is still open, the 4th resolves
        self.assertEqual(process_source(s, "gw", {b(n): [] for n in range(10, 13)})[1], [])
        self.assertIn("SIG-01:habits", [r["id"] for r in process_source(s, "gw", {b(13): []})[1]])


class QuietNeedsCompleteHour(unittest.TestCase):  # review P2 on b76d295
    def test_empty_cut_buckets_then_one_clean_empty_bucket_is_not_an_hour_of_silence(self):
        s = State.new()
        day = 96
        run(s, "fw", {n: [fw(action="skip")] for n in range(0, 4)}, baseline=True)
        run(s, "fw", {n: [] for n in range(4, day)}, baseline=True)
        process_source(s, "fw", {b(n): [] for n in range(day, day + 3)}, partial={b(n) for n in range(day, day + 3)})
        opened, _ = process_source(s, "fw", {b(day + 3): []})  # next run, one clean empty bucket
        self.assertEqual(opened, [])


class PartialSurvivesFailedPulls(unittest.TestCase):  # review P2 on 9c05d7f
    def test_markers_are_kept_relative_to_the_source_cursor(self):
        s = State.new()
        process_source(s, "fw", {b(n): [] for n in range(0, 3)}, partial={b(0), b(1), b(2)})
        s.trim(b(40))  # other sources moved on for 10 h while fw kept failing
        self.assertEqual(len(s.series["partial"]["fw"]), 3)
        s.cursors["fw"] = b(40)
        s.trim(b(40))
        self.assertNotIn("partial", s.series)


class Sig07StaysOpenOverCutWindow(unittest.TestCase):  # review P2 on 72a113a
    def test_sig07_resolves_only_after_a_complete_window(self):
        s = State.new()
        source_failed(s, "fw", b(0), "HTTPError")
        process_source(s, "fw", {b(1): []}, partial={b(1)})
        self.assertEqual(process_source(s, "fw", {b(n): [] for n in range(2, 5)})[1], [])  # b(1) still in window
        self.assertEqual([r["id"] for r in process_source(s, "fw", {b(5): []})[1]], ["SIG-07:fw"])


class Engine(unittest.TestCase):
    def test_baseline_run_opens_nothing(self):  # R4
        s = State.new()
        self.assertEqual(run(s, "http", {0: [http(count=500)]}, baseline=True), ([], []))

    def test_reprocessing_a_bucket_is_idempotent(self):  # AC9
        s1, s2 = State.new(), State.new()
        run(s1, "gw", {0: [gw(count=5)]})
        run(s2, "gw", {0: [gw(count=5)]})
        run(s2, "gw", {0: [gw(count=5)]})
        self.assertEqual(json.loads(s1.dump())["series"], json.loads(s2.dump())["series"])

    def test_cursor_moves_to_last_bucket(self):
        s = State.new()
        run(s, "gw", {0: [], 1: []})
        self.assertEqual(s.cursors["gw"], b(1))

    def test_state_round_trip_and_trim(self):
        s = State.new()
        run(s, "http", {0: [http(count=3)]})
        run(s, "gw", {0: [gw(count=3)]})
        s2 = State.load(s.dump())
        self.assertEqual(s2.dump(), s.dump())
        s2.trim(b(96 * 40))
        self.assertEqual(s2.series.get("ip_401", {}), {})
        self.assertEqual(s2.series.get("auth_fail", {}), {})


if __name__ == "__main__":
    unittest.main()


class Sig08Scraping(unittest.TestCase):  # AC13 (anti-scraping plan L8)
    def test_a_burst_of_pages_in_fifteen_minutes_opens(self):
        s = State.new()
        opened, _ = run(s, "site", {0: [site(count=300)]})
        self.assertEqual(opened, ["SIG-08:h1920244"])

    def test_a_slow_crawl_over_an_hour_opens(self):
        s = State.new()
        opened, _ = run(
            s, "site", {0: [site(count=100)], 1: [site(count=100)], 2: [site(count=100)], 3: [site(count=100)]}
        )
        self.assertEqual(opened, ["SIG-08:h1920244"])

    def test_normal_reading_does_not_open(self):
        s = State.new()
        busy = {n: [site(count=99)] for n in range(4)}  # 396 in the hour, below 400; 99 < 300 per bucket
        self.assertEqual(run(s, "site", busy)[0], [])

    def test_different_addresses_do_not_add_up(self):
        s = State.new()
        rows = [site(ip=f"192.0.2.{i}", count=150) for i in range(10)]
        self.assertEqual(run(s, "site", {0: rows})[0], [])

    def test_hosts_of_one_address_add_up(self):
        s = State.new()
        rows = [site(host="bookchaowalit.com", count=150), site(host="knowledgehub.bookchaowalit.com", count=150)]
        self.assertEqual(run(s, "site", {0: rows})[0], ["SIG-08:h1920244"])

    def test_detail_names_host_and_client_and_state_keeps_no_raw_ip(self):
        s = State.new()
        opened, _ = process_source(s, "site", {b(0): [site(count=320, ua="python-requests")]})
        self.assertIn("bookchaowalit.com", opened[0]["detail"])
        self.assertIn("python-requests", opened[0]["detail"])
        self.assertEqual(opened[0]["ip"], "192.0.2.44")
        self.assertNotIn("192.0.2.44", s.dump())

    def test_resolves_only_after_the_hour_window_and_hold_pass(self):
        s = State.new()
        run(s, "site", {0: [site(count=300)]})
        self.assertEqual(run(s, "site", {n: [] for n in range(1, 7)})[1], [])
        self.assertEqual(run(s, "site", {8: []})[1], ["SIG-08:h1920244"])

    def test_hosts_come_from_the_whole_hour(self):
        s = State.new()
        opened, _ = process_source(
            s,
            "site",
            {b(0): [site(host="bookchaowalit.com", count=200)], b(1): [site(host="wiki.bookchaowalit.com", count=200)]},
        )
        self.assertIn("bookchaowalit.com", opened[0]["detail"])
        self.assertIn("wiki.bookchaowalit.com", opened[0]["detail"])

    def test_site_history_is_kept_from_the_site_cursor_when_pulls_lag(self):
        s = State.new()
        s.put("site_pages", "hx", b(0), 100)
        s.cursors["site"] = b(0)
        s.trim(b(20))  # other sources ran on, `site` failed for hours
        self.assertEqual(s.total("site_pages", "hx", b(0), b(0)), 100)
        s.cursors["site"] = b(20)
        s.trim(b(20))
        self.assertEqual(s.total("site_pages", "hx", b(0), b(0)), 0)

    def test_site_history_keeps_exactly_the_hour_before_the_cursor(self):
        s = State.new()
        for n in range(16, 21):
            s.put("site_pages", "hx", b(n), 1)
        s.cursors["site"] = b(20)
        s.trim(b(30))
        self.assertEqual(s.total("site_pages", "hx", b(0), b(30)), 4)  # buckets 17..20

    def test_alert_names_the_address_hash_so_open_and_resolve_match(self):
        s = State.new()
        opened, _ = process_source(s, "site", {b(0): [site(count=320)]})
        self.assertIn("h1920244", opened[0]["detail"])

    def test_site_series_are_trimmed_to_the_hour(self):
        from security_signals.store import RETENTION

        self.assertEqual((RETENTION["site_pages"], RETENTION["site_hosts"]), (4, 4))
