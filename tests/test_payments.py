import importlib.util
import inspect
import os
import tempfile
import unittest
from datetime import date
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
KTO = (ROOT / "kto.sh").read_text(encoding="utf-8")

IMPORT_STATE = tempfile.TemporaryDirectory()
CONFIG = Path(IMPORT_STATE.name) / "collector.conf"
CONFIG.write_text(
    f'KTO_COLLECTOR_SECRET="payments-test-secret"\nKTO_COLLECTOR_STATE_DIR="{IMPORT_STATE.name}"\n',
    encoding="utf-8",
)
os.environ["KTO_STATS_COLLECTOR_CONFIG"] = str(CONFIG)
SPEC = importlib.util.spec_from_file_location("kto_stats_collector_payments_test", ROOT / "scripts" / "kto-stats-collector.py")
collector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collector)


SAMPLE_FX = {
    "updated_at": 1796030000,
    "source": "open.er-api",
    "rates": {
        "USD": 1.0,
        "EUR": 0.9,
        "RUB": 90.0,
        "ILS": 3.5,
        "HKD": 7.8,
        "GBP": 0.8,
    },
}


class PaymentsTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.orig_state_dir = collector.STATE_DIR
        self.orig_payments_file = collector.PAYMENTS_FILE
        self.orig_ip_notes_file = collector.IP_NOTES_FILE
        self.orig_chat_id = collector.CHAT_ID
        self.orig_allowed_user = collector.ALLOWED_USER_ID
        self.orig_send_message = collector.send_message
        self.orig_send_rich = collector.send_rich_message
        self.orig_edit_message = collector.edit_message_text
        self.orig_edit_rich = collector.edit_rich_message_text
        self.orig_answer_cb = collector.answer_callback
        self.orig_fetch_fx = collector.fetch_payment_fx_rates

        collector.STATE_DIR = self.tmpdir.name
        collector.PAYMENTS_FILE = os.path.join(self.tmpdir.name, "payments.json")
        collector.IP_NOTES_FILE = os.path.join(self.tmpdir.name, "ip_notes.json")
        collector.CHAT_ID = "100500"
        collector.ALLOWED_USER_ID = "646296998"
        collector.PAYMENTS_STATE = {"items": {}, "pending": {}, "fx": {}}
        collector.IP_NOTE_STATE = {"notes": {}, "pending": {}}

        self.sent_plain = []
        self.sent_rich = []
        self.edited_plain = []
        self.edited_rich = []
        self.callbacks = []

        collector.send_message = lambda text, reply_markup=None: (
            self.sent_plain.append((text, reply_markup)) or {"message_id": 10}
        )
        collector.send_rich_message = lambda rich_html, reply_markup=None: (
            self.sent_rich.append((rich_html, reply_markup)) or {"message_id": 11}
        )
        collector.edit_message_text = lambda chat_id, message_id, text, reply_markup=None: (
            self.edited_plain.append((chat_id, message_id, text, reply_markup)) or True
        )
        collector.edit_rich_message_text = lambda chat_id, message_id, rich_html, reply_markup=None: (
            self.edited_rich.append((chat_id, message_id, rich_html, reply_markup)) or True
        )
        collector.answer_callback = lambda cid, text="": self.callbacks.append((cid, text))
        collector.fetch_payment_fx_rates = lambda timeout=5: {
            "updated_at": collector.now_ts(),
            "source": "mock",
            "rates": dict(SAMPLE_FX["rates"]),
        }

    def tearDown(self):
        collector.STATE_DIR = self.orig_state_dir
        collector.PAYMENTS_FILE = self.orig_payments_file
        collector.IP_NOTES_FILE = self.orig_ip_notes_file
        collector.CHAT_ID = self.orig_chat_id
        collector.ALLOWED_USER_ID = self.orig_allowed_user
        collector.send_message = self.orig_send_message
        collector.send_rich_message = self.orig_send_rich
        collector.edit_message_text = self.orig_edit_message
        collector.edit_rich_message_text = self.orig_edit_rich
        collector.answer_callback = self.orig_answer_cb
        collector.fetch_payment_fx_rates = self.orig_fetch_fx
        self.tmpdir.cleanup()

    def test_date_parsing_and_calendar_month_renewal(self):
        today = date(2026, 11, 30)
        self.assertEqual(collector.parse_payment_date("30.12.2026", today=today), ("2026-12-30", "30.12.2026"))
        self.assertEqual(collector.parse_payment_date("5.1.27", today=today), ("2027-01-05", "05.01.2027"))
        self.assertEqual(collector.parse_payment_date("15.12", today=today), ("2026-12-15", "15.12.2026"))
        self.assertEqual(collector.parse_payment_date("10.01", today=today), ("2027-01-10", "10.01.2027"))
        self.assertEqual(collector.parse_payment_date("2026-12-05", today=today), ("2026-12-05", "05.12.2026"))
        self.assertEqual(collector.parse_payment_date("бессрочно", today=today), ("", "бессрочно"))
        with self.assertRaises(ValueError):
            collector.parse_payment_date("31.02.2026", today=today)

        self.assertEqual(collector.add_months_to_iso_date("2026-01-31", 1), ("2026-02-28", "28.02.2026"))
        self.assertEqual(collector.add_months_to_iso_date("2026-12-15", 1), ("2027-01-15", "15.01.2027"))

    def test_url_and_amount_normalization(self):
        self.assertEqual(collector.normalize_payment_url("-"), "")
        self.assertEqual(collector.normalize_payment_url("cp.coolhousing.net/bill"), "https://cp.coolhousing.net/bill")
        self.assertEqual(collector.payment_url_label("https://www.cp.coolhousing.net/billing"), "cp.coolhousing.net")
        with self.assertRaises(ValueError):
            collector.normalize_payment_url("javascript:alert(1)")

        self.assertEqual(collector.parse_payment_amount("19.95€"), ("19.95€", 19.95, "€"))
        self.assertEqual(collector.parse_payment_amount("$15"), ("$15", 15.0, "$"))
        self.assertEqual(collector.parse_payment_amount("1 500 ₽"), ("1 500 ₽", 1500.0, "₽"))
        self.assertEqual(collector.parse_payment_amount("50₪"), ("50₪", 50.0, "₪"))
        self.assertEqual(collector.parse_payment_amount("HK$600"), ("HK$600", 600.0, "HK$"))
        self.assertEqual(collector.parse_payment_amount("50 бел. руб"), ("50 бел. руб", 50.0, "BYN"))

    def test_fx_payload_parsers_and_conversion_totals(self):
        r1 = collector.parse_payment_fx_payload("open.er-api", {"rates": {"USD": 1, "EUR": 0.9, "RUB": 82.5, "ILS": 3.3}})
        self.assertEqual(r1["RUB"], 82.5)
        self.assertEqual(r1["EUR"], 0.9)
        self.assertEqual(r1["ILS"], 3.3)

        r2 = collector.parse_payment_fx_payload("jsdelivr-fx", {"usd": {"usd": 1, "eur": 0.91, "rub": 83.0}})
        self.assertEqual(r2["RUB"], 83.0)
        self.assertEqual(r2["EUR"], 0.91)

        r3 = collector.parse_payment_fx_payload("cbr-xml-daily", {
            "Valute": {
                "USD": {"Value": 80.0, "Nominal": 1},
                "EUR": {"Value": 88.0, "Nominal": 1},
                "KZT": {"Value": 16.0, "Nominal": 100},
            }
        })
        self.assertAlmostEqual(r3["RUB"], 80.0)
        self.assertAlmostEqual(r3["EUR"], 80.0 / 88.0)
        self.assertAlmostEqual(r3["KZT"], 80.0 / 0.16)

        # Multi-currency conversion math:
        # 9€ / 0.9 = $10; $15 = $15; 900₽ / 90 = $10; 35₪ / 3.5 = $10 => total $45 / 4 050 ₽
        items = [
            {"amount_value": 9.0, "currency": "€"},
            {"amount_value": 15.0, "currency": "$"},
            {"amount_value": 900.0, "currency": "₽"},
            {"amount_value": 35.0, "currency": "₪"},
        ]
        fx = {"updated_at": collector.now_ts(), "source": "mock", "rates": dict(SAMPLE_FX["rates"])}
        summary = collector.payments_totals_summary(items, fx_state=fx)
        self.assertEqual(summary["total_usd"], 45.0)
        self.assertEqual(summary["total_rub"], 4050.0)
        self.assertEqual(summary["footer"], "Всего: 4 | Итого: ≈ $45 / 4 050 ₽")
        self.assertIn("По валютам: €9 + $15 + 900 ₽ + ₪35", summary["meta_lines"][0])
        self.assertIn("1$ = 90.00 ₽", summary["meta_lines"][1])
        self.assertIn("1€ = 100.00 ₽", summary["meta_lines"][1])

        # Offline fallback when no FX rates available
        offline_summary = collector.payments_totals_summary(items, fx_state={})
        self.assertIsNone(offline_summary["total_usd"])
        self.assertEqual(offline_summary["footer"], "Всего: 4 | Итого: €9 + $15 + 900 ₽ + ₪35")

    def test_payments_add_interactive_dialog_and_rich_table(self):
        collector.handle_payments_command("/payments add", "100500", "646296998")
        self.assertTrue(collector.peek_pending_payments("100500", "646296998"))
        self.assertEqual(len(self.sent_plain), 1)
        self.assertIn("Добавить оплату сервера", self.sent_plain[0][0])

        handled = collector.handle_pending_payments(
            "100500",
            "646296998",
            "Чехия (Coolhousing)\n30.12.2026\n9€\ncp.coolhousing.net/client\n\n"
            "Гонконг (V.PS)\n02.12.2026\n18 eur\nhttps://vps.hosting/clientarea/",
        )
        self.assertTrue(handled)
        self.assertIsNone(collector.peek_pending_payments("100500", "646296998"))
        self.assertEqual(len(collector.PAYMENTS_STATE["items"]), 2)
        self.assertEqual(len(self.sent_rich), 1)

        # 27€ / 0.9 = $30 / 2 700 ₽
        rich_html = collector.aggregate_payments_rich_message(today=date(2026, 11, 30))
        self.assertIn('<table bordered striped>', rich_html)
        self.assertIn('<th align="center">Сервер</th>', rich_html)
        self.assertIn('<th align="center">Окончание</th>', rich_html)
        self.assertIn('<th align="center">Сумма</th>', rich_html)
        self.assertIn('<th align="center">Биллинг</th>', rich_html)
        # Nearest expiry (Hong Kong 02.12.2026) sorted before Czechia (30.12.2026)
        self.assertLess(rich_html.index("Гонконг (V.PS)"), rich_html.index("Чехия (Coolhousing)"))
        self.assertIn('🟡 02.12.2026 (2д)', rich_html)
        self.assertIn('<a href="https://vps.hosting/clientarea/">vps.hosting</a>', rich_html)
        self.assertIn('<a href="https://cp.coolhousing.net/client">cp.coolhousing.net</a>', rich_html)
        self.assertIn("Всего: 2 | Итого: ≈ $30 / 2 700 ₽", rich_html)
        self.assertIn("<b>По валютам:</b> €27", rich_html)
        self.assertIn("<b>Курс:</b> 1$ = 90.00 ₽ | 1€ = 100.00 ₽", rich_html)
        self.assertIn("Скоро продление", rich_html)

        # Persistence round-trip (items + cached FX rates)
        collector.PAYMENTS_STATE = {"items": {}, "pending": {}, "fx": {}}
        collector.load_payments_state()
        self.assertEqual(len(collector.PAYMENTS_STATE["items"]), 2)
        self.assertEqual(collector.PAYMENTS_STATE["fx"]["rates"]["RUB"], 90.0)

    def test_payments_invalid_input_keeps_dialog_open_and_updates_existing_name(self):
        collector.handle_payments_command("/payments add", "100500", "646296998")
        self.assertTrue(collector.handle_pending_payments("100500", "646296998", "Только одна строка"))
        self.assertIsNotNone(collector.peek_pending_payments("100500", "646296998"))
        self.assertIn("Не получилось разобрать", self.sent_plain[-1][0])

        self.assertTrue(collector.handle_pending_payments("100500", "646296998", "Израиль\n15.12.2026\n50₪"))
        self.assertEqual(len(collector.PAYMENTS_STATE["items"]), 1)
        rec = list(collector.PAYMENTS_STATE["items"].values())[0]
        self.assertEqual(rec["billing_url"], "")

        collector.handle_payments_command(
            "/payments add\nизраиль\n20.01.2027\n80₪\nhttps://empire-il.co.il/vps/",
            "100500",
            "646296998",
        )
        self.assertEqual(len(collector.PAYMENTS_STATE["items"]), 1)
        rec = list(collector.PAYMENTS_STATE["items"].values())[0]
        self.assertEqual(rec["expires_at"], "2027-01-20")
        self.assertEqual(rec["amount"], "80₪")
        self.assertEqual(rec["billing_url"], "https://empire-il.co.il/vps/")

    def test_callbacks_renew_edit_delete_and_auth_guard(self):
        collector.handle_payments_command(
            "/payments add\nШвейцария\n10.12.2026\n10$\nhttps://bill.example.ch",
            "100500",
            "646296998",
        )
        item_id = list(collector.PAYMENTS_STATE["items"].keys())[0]

        self.assertTrue(collector.handle_payments_callback({
            "id": "cb0",
            "data": f"pay:del:{item_id}",
            "from": {"id": 999999},
            "message": {"chat": {"id": 100500}, "message_id": 50},
        }))
        self.assertEqual(self.callbacks[-1], ("cb0", "нет доступа"))
        self.assertIn(item_id, collector.PAYMENTS_STATE["items"])

        self.assertTrue(collector.handle_payments_callback({
            "id": "cb1",
            "data": f"pay:renew:{item_id}",
            "from": {"id": 646296998},
            "message": {"chat": {"id": 100500}, "message_id": 50},
        }))
        self.assertEqual(collector.PAYMENTS_STATE["items"][item_id]["expires_at"], "2027-01-10")
        self.assertIn("10.01.2027", self.callbacks[-1][1])

        self.assertTrue(collector.handle_payments_callback({
            "id": "cb2",
            "data": f"pay:edit:{item_id}",
            "from": {"id": 646296998},
            "message": {"chat": {"id": 100500}, "message_id": 50},
        }))
        self.assertEqual(collector.peek_pending_payments("100500", "646296998")["action"], "edit")
        self.assertTrue(collector.handle_pending_payments(
            "100500",
            "646296998",
            "Швейцария-2\n15.01.2027\n12$\nhttps://my.example.ch",
        ))
        self.assertEqual(collector.PAYMENTS_STATE["items"][item_id]["name"], "Швейцария-2")
        self.assertEqual(collector.PAYMENTS_STATE["items"][item_id]["amount"], "12$")

        self.assertTrue(collector.handle_payments_callback({
            "id": "cb3",
            "data": f"pay:del:{item_id}",
            "from": {"id": 646296998},
            "message": {"chat": {"id": 100500}, "message_id": 50},
        }))
        self.assertEqual(len(collector.PAYMENTS_STATE["items"]), 0)

    def test_plain_fallback_and_help_wiring(self):
        collector.send_rich_message = lambda *_a, **_kw: False
        collector.handle_payments_command(
            "/payments add\nГермания\n01.11.2026\n9€\nhttps://hetzner.com",
            "100500",
            "646296998",
        )
        plain = collector.aggregate_payments_plain_message(today=date(2026, 11, 30))
        self.assertIn("🔴 01.11.2026 (-29д)", plain)
        self.assertIn('<a href="https://hetzner.com">hetzner.com</a>', plain)
        self.assertIn("Всего: 1 | Итого: ≈ $10 / 900 ₽", plain)
        self.assertIn("1$ = 90.00 ₽", plain)

        self.assertIn("/payments", collector.bot_help_command_names())
        self.assertLessEqual(len(collector.bot_help_message()), 4096)
        self.assertIn("handle_payments_command", inspect.getsource(collector.bot_loop))
        self.assertIn("handle_pending_payments", inspect.getsource(collector.bot_loop))
        self.assertIn("handle_payments_callback", inspect.getsource(collector.bot_loop))
        self.assertIn("pop_pending_payments", inspect.getsource(collector.bot_loop))
        self.assertEqual(collector.COLLECTOR_BUILD, "v366")
        self.assertIn('SCRIPT_BUILD="v366"', KTO)


if __name__ == "__main__":
    unittest.main()
