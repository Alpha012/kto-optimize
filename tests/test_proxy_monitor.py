import importlib.util
import json
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
KTO = (ROOT / "kto.sh").read_text(encoding="utf-8")

IMPORT_STATE = tempfile.TemporaryDirectory()
CONFIG = Path(IMPORT_STATE.name) / "collector.conf"
CONFIG.write_text(
    f'KTO_COLLECTOR_SECRET="proxy-test-secret"\nKTO_COLLECTOR_STATE_DIR="{IMPORT_STATE.name}"\n',
    encoding="utf-8",
)
os.environ["KTO_STATS_COLLECTOR_CONFIG"] = str(CONFIG)
SPEC = importlib.util.spec_from_file_location("kto_stats_collector_proxy_test", ROOT / "scripts" / "kto-stats-collector.py")
collector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collector)


class LocalMockSocksServer:
    def __init__(self, expected_user="", expected_pass="", connect_rep=0, http_response=b"HTTP/1.1 204 No Content\r\n\r\n"):
        self.expected_user = expected_user
        self.expected_pass = expected_pass
        self.connect_rep = connect_rep
        self.http_response = http_response
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _recv_exact(self, conn, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf.extend(chunk)
        return bytes(buf)

    def _serve(self):
        self.sock.settimeout(0.2)
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(2.0)
                ver, nmethods = self._recv_exact(conn, 2)
                methods = self._recv_exact(conn, nmethods)
                if self.expected_user or self.expected_pass:
                    if 2 not in methods:
                        conn.sendall(b"\x05\xff")
                        continue
                    conn.sendall(b"\x05\x02")
                    _aver, ulen = self._recv_exact(conn, 2)
                    user = self._recv_exact(conn, ulen).decode("utf-8")
                    plen = self._recv_exact(conn, 1)[0]
                    pwd = self._recv_exact(conn, plen).decode("utf-8")
                    if user != self.expected_user or pwd != self.expected_pass:
                        conn.sendall(b"\x01\x01")
                        continue
                    conn.sendall(b"\x01\x00")
                else:
                    conn.sendall(b"\x05\x00")

                _rver, _cmd, _rsv, atyp = self._recv_exact(conn, 4)
                if atyp == 1:
                    self._recv_exact(conn, 6)
                elif atyp == 3:
                    dlen = self._recv_exact(conn, 1)[0]
                    self._recv_exact(conn, dlen + 2)
                elif atyp == 4:
                    self._recv_exact(conn, 18)

                conn.sendall(bytes([5, self.connect_rep, 0, 1, 127, 0, 0, 1, 0, 80]))
                if self.connect_rep != 0:
                    continue
                req = conn.recv(1024)
                if req:
                    conn.sendall(self.http_response)
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except Exception:
            pass
        self.thread.join(timeout=1.0)


class ProxyMonitorTests(unittest.TestCase):
    def setUp(self):
        self.state = tempfile.TemporaryDirectory()
        collector.STATE_DIR = self.state.name
        collector.PROXY_STATE_FILE = os.path.join(self.state.name, "proxy_monitor.json")
        collector.PROXY_STATE = {"proxies": {}, "last_poll_at": 0, "falls": {}}
        self._orig = {
            "BOT_TOKEN": collector.BOT_TOKEN,
            "CHAT_ID": collector.CHAT_ID,
            "ALLOWED_USER_ID": collector.ALLOWED_USER_ID,
            "PROXY_BOT_TOKEN": collector.PROXY_BOT_TOKEN,
            "PROXY_CHAT_ID": collector.PROXY_CHAT_ID,
            "PROXY_THREAD_ID": collector.PROXY_THREAD_ID,
            "PROXY_BOT_POLLING": collector.PROXY_BOT_POLLING,
            "PROXY_MONITOR_ENABLED": collector.PROXY_MONITOR_ENABLED,
            "PROXY_FAIL_CONFIRM": collector.PROXY_FAIL_CONFIRM,
            "PROXY_STATIC_LIST": collector.PROXY_STATIC_LIST,
            "REMNA_API_URL": collector.REMNA_API_URL,
            "REMNA_API_TOKEN": collector.REMNA_API_TOKEN,
            "discover_proxies": collector.discover_proxies,
            "probe_proxies_parallel": collector.probe_proxies_parallel,
            "send_proxy_message": collector.send_proxy_message,
            "send_proxy_rich_message": collector.send_proxy_rich_message,
            "send_message": collector.send_message,
            "send_rich_message": collector.send_rich_message,
            "tg_call_with_token": collector.tg_call_with_token,
            "now_ts": collector.now_ts,
        }
        collector.BOT_TOKEN = "main-bot-token"
        collector.CHAT_ID = "-1001111111111"
        collector.ALLOWED_USER_ID = "646296998"
        collector.PROXY_BOT_TOKEN = "proxy-bot-token"
        collector.PROXY_CHAT_ID = "-1002222222222"
        collector.PROXY_THREAD_ID = ""
        collector.PROXY_BOT_POLLING = True
        collector.PROXY_MONITOR_ENABLED = True
        collector.PROXY_FAIL_CONFIRM = 2
        collector.PROXY_STATIC_LIST = ""

    def tearDown(self):
        for k, v in self._orig.items():
            setattr(collector, k, v)
        self.state.cleanup()

    def test_extract_remna_proxies_deduplicates_flat_and_servers_schemas(self):
        payload = {
            "response": {
                "total": 2,
                "configProfiles": [
                    {
                        "uuid": "p1",
                        "name": "VLESS-Finland",
                        "config": {
                            "outbounds": [
                                {"tag": "DIRECT", "protocol": "freedom", "settings": {}},
                                {
                                    "tag": "Gemini-CH-2",
                                    "protocol": "socks",
                                    "settings": {"address": "198.51.100.2", "port": 11000, "user": "u2", "pass": "secret2"},
                                },
                                {
                                    "tag": "Gemini-CH-1",
                                    "protocol": "socks",
                                    "settings": {
                                        "servers": [
                                            {"address": "198.51.100.1", "port": 62234, "users": [{"user": "u1", "pass": "secret1"}]}
                                        ]
                                    },
                                },
                            ]
                        },
                    },
                    {
                        "uuid": "p2",
                        "name": "Hysteria-Latvia",
                        "config": json.dumps({
                            "outbounds": [
                                {
                                    "tag": "Gemini-CH-2",
                                    "protocol": "socks",
                                    "settings": {"address": "198.51.100.2", "port": 11000, "user": "u2", "pass": "secret2"},
                                }
                            ]
                        }),
                    },
                ],
            }
        }
        profiles = collector.remna_profiles_payload(payload)
        extracted = collector.finalize_proxy_targets(collector.extract_remna_proxies(profiles))
        self.assertEqual([item["name"] for item in extracted], ["Gemini-CH-1", "Gemini-CH-2"])
        self.assertEqual(extracted[1]["profiles"], ["Hysteria-Latvia", "VLESS-Finland"])
        self.assertEqual(extracted[0]["pass"], "secret1")

    def test_parse_static_proxies_formats(self):
        raw = "Proxy-A=198.51.100.10:11000:alice:p@ss:1; Proxy-B=http://bob:pw2@198.51.100.11:8080\n198.51.100.12:1080"
        items = collector.finalize_proxy_targets(collector.parse_static_proxies(raw))
        by_name = {i["name"]: i for i in items}
        self.assertIn("Proxy-A", by_name)
        self.assertEqual(by_name["Proxy-A"]["pass"], "p@ss:1")
        self.assertEqual(by_name["Proxy-A"]["protocol"], "socks")
        self.assertEqual(by_name["Proxy-B"]["protocol"], "http")
        self.assertEqual(by_name["Proxy-B"]["port"], 8080)
        self.assertIn("198.51.100.12:1080", by_name)

    def test_probe_proxy_real_socks5_success_auth_fail_and_connect_error(self):
        ok_srv = LocalMockSocksServer(expected_user="u_ok", expected_pass="p_ok", connect_rep=0)
        bad_rep_srv = LocalMockSocksServer(expected_user="u_ok", expected_pass="p_ok", connect_rep=5)
        try:
            proxy_ok = {"protocol": "socks", "address": "127.0.0.1", "port": ok_srv.port, "user": "u_ok", "pass": "p_ok"}
            res = collector.probe_proxy(proxy_ok, timeout_sec=3, probe_host="127.0.0.1", probe_port=80, probe_path="/generate_204")
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["status_code"], 204)
            self.assertGreaterEqual(res["latency_ms"], 1)

            proxy_wrong_pw = {"protocol": "socks", "address": "127.0.0.1", "port": ok_srv.port, "user": "u_ok", "pass": "wrong"}
            res_auth = collector.probe_proxy(proxy_wrong_pw, timeout_sec=3, probe_host="127.0.0.1", probe_port=80)
            self.assertFalse(res_auth["ok"])
            self.assertIn("авторизации", res_auth["error"])

            proxy_rep = {"protocol": "socks", "address": "127.0.0.1", "port": bad_rep_srv.port, "user": "u_ok", "pass": "p_ok"}
            res_rep = collector.probe_proxy(proxy_rep, timeout_sec=3, probe_host="127.0.0.1", probe_port=80)
            self.assertFalse(res_rep["ok"])
            self.assertIn("отклонено", res_rep["error"])
        finally:
            ok_srv.close()
            bad_rep_srv.close()

    def test_state_machine_flap_protection_alerts_and_no_password_persistence(self):
        p1 = {
            "key": "socks://198.51.100.1:11000#aaaa1111",
            "protocol": "socks",
            "name": "Gemini-CH-1",
            "tags": ["Gemini-CH-1"],
            "profiles": ["VLESS-Finland", "VLESS-Germany", "VLESS-Latvia", "Hysteria-Latvia"],
            "address": "198.51.100.1",
            "port": 11000,
            "user": "secret_user_1",
            "pass": "super_secret_pass_1",
        }
        p2 = {
            "key": "socks://198.51.100.2:11000#bbbb2222",
            "protocol": "socks",
            "name": "Gemini-CH-2",
            "tags": ["Gemini-CH-2"],
            "profiles": ["VLESS-Finland"],
            "address": "198.51.100.2",
            "port": 11000,
            "user": "secret_user_2",
            "pass": "super_secret_pass_2",
        }
        sent = []
        clock = [1700000000]
        probe_state = {
            p1["key"]: {"ok": True, "latency_ms": 120, "error": ""},
            p2["key"]: {"ok": True, "latency_ms": 140, "error": ""},
        }
        collector.now_ts = lambda: clock[0]
        collector.discover_proxies = lambda: ([p1, p2], True, "")
        collector.probe_proxies_parallel = lambda proxies, timeout_sec=None: dict(probe_state)
        collector.send_proxy_message = lambda text, reply_markup=None: (sent.append(text), True)[1]

        # 1) Initial healthy poll: no spam alert
        r1 = collector.proxy_monitor_poll_once(notify=True)
        self.assertEqual(r1["alive"], 2)
        self.assertEqual(sent, [])

        # Verify saved JSON contains zero credentials
        raw_state = Path(collector.PROXY_STATE_FILE).read_text(encoding="utf-8")
        self.assertNotIn("super_secret_pass_1", raw_state)
        self.assertNotIn("secret_user_1", raw_state)

        # 2) Single failure on p1 (fail_confirm=2): must NOT alert yet
        clock[0] += 60
        probe_state[p1["key"]] = {"ok": False, "latency_ms": 0, "error": "таймаут (8с)"}
        collector.proxy_monitor_poll_once(notify=True)
        self.assertEqual(sent, [])

        # 2b) Running /stats_proxy command must NOT prematurely flip alert state
        main_msgs = []
        collector.send_rich_message = lambda _html, **_kw: False
        collector.send_message = lambda text, reply_markup=None: (main_msgs.append(text), True)[1]
        collector.handle_proxies_command()
        self.assertEqual(len(main_msgs), 1)
        self.assertIn("<b>Статистика прокси</b>", main_msgs[0])
        self.assertIn("SLA за сегодня:", main_msgs[0])
        self.assertEqual(sent, [])

        # 3) Second consecutive failure on p1: fires #proxyConnectionLost
        clock[0] += 60
        collector.proxy_monitor_poll_once(notify=True)
        self.assertEqual(len(sent), 1)
        down_msg = sent[0]
        self.assertIn(collector.LOST_EMOJI, down_msg)
        self.assertIn("#proxyConnectionLost", down_msg)
        self.assertIn(collector.ALERT_SEPARATOR, down_msg)
        self.assertIn("Gemini-CH-1", down_msg)
        self.assertIn("198.51.100.1:11000", down_msg)
        self.assertIn("таймаут (8с)", down_msg)
        self.assertIn("1/2", down_msg)
        self.assertIn("4 шт.", down_msg)
        self.assertNotIn("Все прокси недоступны", down_msg)

        # 4) Third failure on p1 while already down: no duplicate alert
        clock[0] += 60
        collector.proxy_monitor_poll_once(notify=True)
        self.assertEqual(len(sent), 1)

        # 5) p2 also fails twice -> all proxies down warning included
        probe_state[p2["key"]] = {"ok": False, "latency_ms": 0, "error": "соединение отклонено"}
        clock[0] += 60
        collector.proxy_monitor_poll_once(notify=True)
        self.assertEqual(len(sent), 1)
        clock[0] += 60
        collector.proxy_monitor_poll_once(notify=True)
        self.assertEqual(len(sent), 2)
        self.assertIn("0/2", sent[1])
        self.assertIn("Все прокси недоступны", sent[1])

        # 6) p1 recovers -> fires #proxyConnectionRestored with latency and downtime
        clock[0] += 180
        probe_state[p1["key"]] = {"ok": True, "latency_ms": 185, "error": ""}
        collector.proxy_monitor_poll_once(notify=True)
        self.assertEqual(len(sent), 3)
        up_msg = sent[2]
        self.assertIn(collector.RESTORED_EMOJI, up_msg)
        self.assertIn("#proxyConnectionRestored", up_msg)
        self.assertIn("Gemini-CH-1", up_msg)
        self.assertIn("185 мс", up_msg)
        self.assertIn("Простой:", up_msg)
        self.assertIn("1/2", up_msg)

    def test_send_proxy_message_uses_dedicated_bot_chat_thread_and_emoji_fallback(self):
        calls = []

        def fake_tg(token, method, data=None, timeout=25):
            calls.append((token, method, dict(data or {})))
            if len(calls) == 1:
                raise RuntimeError("Bad Request: DOCUMENT_INVALID tg-emoji")
            return {"ok": True, "result": {"message_id": 77, "chat": {"id": data["chat_id"]}}}

        collector.tg_call_with_token = fake_tg
        collector.PROXY_BOT_TOKEN = "dedicated-token"
        collector.PROXY_CHAT_ID = "-100999888777"
        collector.PROXY_THREAD_ID = "42"
        res = collector.send_proxy_message(f"{collector.LOST_EMOJI} #proxyConnectionLost\n<b>Test</b>")
        self.assertTrue(res)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][0], "dedicated-token")
        self.assertEqual(calls[0][2]["chat_id"], "-100999888777")
        self.assertEqual(calls[0][2]["message_thread_id"], "42")
        self.assertNotIn("<tg-emoji", calls[1][2]["text"])
        self.assertIn("🚨", calls[1][2]["text"])

        # Fallback to collector BOT_TOKEN / CHAT_ID when dedicated proxy values empty
        collector.PROXY_BOT_TOKEN = ""
        collector.PROXY_CHAT_ID = ""
        self.assertEqual(collector.proxy_telegram_target(), ("main-bot-token", "-1001111111111"))

    def test_stats_proxy_rich_and_plain_reports_include_sla_falls_and_downtime(self):
        clock = [1700003600]
        collector.now_ts = lambda: clock[0]
        p1 = {
            "key": "socks://198.51.100.1:11000#aaaa",
            "protocol": "socks",
            "name": "Gemini-CH-1",
            "tags": ["Gemini-CH-1"],
            "profiles": ["VLESS-Finland", "VLESS-Germany"],
            "address": "198.51.100.1",
            "port": 11000,
            "user": "u1",
            "pass": "p1",
        }
        p2 = {
            "key": "socks://198.51.100.2:11000#bbbb",
            "protocol": "socks",
            "name": "Gemini-CH-2",
            "tags": ["Gemini-CH-2"],
            "profiles": ["VLESS-Finland"],
            "address": "198.51.100.2",
            "port": 11000,
            "user": "u2",
            "pass": "p2",
        }
        probe_state = {
            p1["key"]: {"ok": True, "latency_ms": 180, "error": ""},
            p2["key"]: {"ok": True, "latency_ms": 220, "error": ""},
        }
        collector.discover_proxies = lambda: ([p1, p2], True, "")
        collector.probe_proxies_parallel = lambda proxies, timeout_sec=None: dict(probe_state)
        collector.send_proxy_message = lambda text, reply_markup=None, thread_id=None: True

        # Healthy poll -> p2 drops for 2 polls -> recovers after 120s -> p1 drops for 2 polls (still down)
        collector.proxy_monitor_poll_once(notify=True)
        probe_state[p2["key"]] = {"ok": False, "latency_ms": 0, "error": "таймаут (8с)"}
        clock[0] += 60
        collector.proxy_monitor_poll_once(notify=True)
        clock[0] += 60
        collector.proxy_monitor_poll_once(notify=True)
        clock[0] += 120
        probe_state[p2["key"]] = {"ok": True, "latency_ms": 200, "error": ""}
        collector.proxy_monitor_poll_once(notify=True)

        probe_state[p1["key"]] = {"ok": False, "latency_ms": 0, "error": "соединение отклонено"}
        clock[0] += 60
        collector.proxy_monitor_poll_once(notify=True)
        clock[0] += 60
        collector.proxy_monitor_poll_once(notify=True)

        plain = collector.aggregate_proxy_message()
        self.assertIn("<b>Статистика прокси</b>", plain)
        self.assertIn("<b>Живо: 1/2</b>", plain)
        self.assertIn("<b>SLA за сегодня:", plain)
        self.assertIn("<b>Средний пинг: 200 мс</b>", plain)
        self.assertIn("<b>Общее кол-во падений за сегодня: 2</b>", plain)
        self.assertIn("<b>Топ лист прокси которые падали:</b>", plain)
        self.assertIn("Gemini-CH-1: 1 раз", plain)
        self.assertIn("Gemini-CH-2: 1 раз", plain)
        self.assertIn("соединение отклонено", plain)

        rich = collector.aggregate_proxy_rich_message()
        self.assertIn("<h3>Статистика прокси</h3>", rich)
        self.assertIn("<table bordered striped>", rich)
        self.assertIn('<th align="center">Прокси</th>', rich)
        self.assertIn('<th align="center">SLA</th>', rich)
        self.assertIn("<h4>На данный момент</h4>", rich)
        self.assertIn("<details><summary>Топ падений</summary>", rich)

        # send_stats_proxy prefers rich, falls back to plain when rich fails, and routes to proxy target
        rich_sent = []
        plain_sent = []
        collector.send_proxy_rich_message = lambda html_text, thread_id=None: (rich_sent.append((html_text, thread_id)), True)[1]
        collector.send_proxy_message = lambda text, thread_id=None: (plain_sent.append((text, thread_id)), True)[1]
        self.assertTrue(collector.send_stats_proxy(use_rich=True, proxy_target=True, thread_id="99"))
        self.assertEqual(len(rich_sent), 1)
        self.assertEqual(rich_sent[0][1], "99")
        self.assertEqual(len(plain_sent), 0)

        collector.send_proxy_rich_message = lambda html_text, thread_id=None: False
        self.assertTrue(collector.send_stats_proxy(use_rich=True, proxy_target=True, thread_id="99"))
        self.assertEqual(len(plain_sent), 1)
        self.assertIn("<b>Статистика прокси</b>", plain_sent[0][0])

    def test_proxy_bot_polling_guards_and_acl(self):
        collector.PROXY_BOT_TOKEN = "different-token"
        collector.BOT_TOKEN = "main-bot-token"
        collector.PROXY_CHAT_ID = "-1002222222222"
        collector.PROXY_BOT_POLLING = True
        self.assertTrue(collector.proxy_bot_polling_enabled())

        # Same token as main bot must NOT spawn duplicate poller
        collector.PROXY_BOT_TOKEN = "main-bot-token"
        self.assertFalse(collector.proxy_bot_polling_enabled())

        # ACL allows ALLOWED_USER_ID or anonymous group admin, rejects other chats/users
        self.assertTrue(collector.proxy_bot_message_allowed(
            {"chat": {"id": -1002222222222}, "from": {"id": 646296998}}, "-1002222222222"
        ))
        self.assertTrue(collector.proxy_bot_message_allowed(
            {"chat": {"id": -1002222222222}, "sender_chat": {"id": -1002222222222}}, "-1002222222222"
        ))
        self.assertFalse(collector.proxy_bot_message_allowed(
            {"chat": {"id": -1002222222222}, "from": {"id": 123456}}, "-1002222222222"
        ))
        self.assertFalse(collector.proxy_bot_message_allowed(
            {"chat": {"id": -1009999999999}, "from": {"id": 646296998}}, "-1002222222222"
        ))

    def test_kto_sh_wires_proxy_monitor_config_menu_and_build_v359(self):
        self.assertIn('SCRIPT_BUILD="v359"', KTO)
        self.assertEqual(collector.COLLECTOR_BUILD, "v359")
        for needle in (
            "KTO_COLLECTOR_PROXY_MONITOR_ENABLED",
            "KTO_COLLECTOR_PROXY_BOT_TOKEN",
            "KTO_COLLECTOR_PROXY_CHAT_ID",
            "KTO_COLLECTOR_PROXY_THREAD_ID",
            "KTO_COLLECTOR_PROXY_BOT_POLLING",
            "KTO_COLLECTOR_PROXY_POLL_SEC",
            "KTO_COLLECTOR_PROXY_TIMEOUT_SEC",
            "KTO_COLLECTOR_PROXY_FAIL_CONFIRM",
            "stats_collector_proxy_menu",
            "Мониторинг прокси (Telegram)",
            "collector-proxy|proxy-alerts|proxy-monitor",
            "proxy-status|collector-proxy-status",
            "proxy-test|collector-proxy-test",
        ):
            self.assertIn(needle, KTO)


if __name__ == "__main__":
    unittest.main()
