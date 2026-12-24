import io
import json
import pathlib
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from bridge import Bridge, Handler


class FileTransferTests(unittest.TestCase):
    def setUp(self):
        self.bridge = Bridge({"owner_id": 42, "telegram_token": "fake:tg",
                              "gateway_proxy_token": "fake:proxy", "bridge_hook_token": "hook",
                              "policy_endpoint": "http://localhost:1",
                              "policy_hook_token": "policy", "policy_approve_token": "approve"})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.bridge = self.bridge
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        # Save the real opener before mocking the bridge's upstream connection.
        self.local_open = urllib.request.urlopen
        self.upstream = patch("bridge.urllib.request.urlopen")
        self.open_mock = self.upstream.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)
        self.upstream.stop()

    def request(self, path, body=None, headers=None):
        request = urllib.request.Request(self.base + path, body, headers or {})
        try:
            with self.local_open(request, timeout=5) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    def upstream_response(self, content, mime="application/octet-stream"):
        def respond(*args, **kwargs):
            response = io.BytesIO(content)
            response.headers = {"Content-Type": mime, "Content-Length": str(len(content))}
            return response
        self.open_mock.side_effect = respond

    def multipart(self, field, filename, content, extra_fields=None):
        boundary = "test-file-boundary"
        body = b""
        for name, value in {"chat_id": "42", **(extra_fields or {})}.items():
            body += (f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"'
                     f'\r\n\r\n{value}\r\n').encode()
        body += (f'--{boundary}\r\nContent-Disposition: form-data; name="{field}"; '
                 f'filename="{filename}"\r\nContent-Type: application/octet-stream\r\n\r\n').encode()
        body += content + f"\r\n--{boundary}--\r\n".encode()
        return body, {"Content-Type": f"multipart/form-data; boundary={boundary}"}

    def test_sdk_encoded_and_raw_credentials_download_all_attachment_types(self):
        content = b"\x00\xff\xfeattachment\r\nbytes\x00"
        self.upstream_response(content)
        for credential in ("fake:proxy", "fake%3Aproxy"):
            for filename in ("photos/file.jpg", "documents/file.pdf", "documents/file.zip",
                             "voice/file.ogg", "videos/file.mp4"):
                with self.subTest(credential=credential, filename=filename):
                    self.assertEqual(self.request(f"/file/bot{credential}/{filename}"), (200, content))
                    self.open_mock.assert_called_with("https://api.telegram.org/file/botfake:tg/" + filename,
                                                      timeout=35)

    def test_wrong_credentials_and_unsafe_paths_never_reach_telegram(self):
        for path, status in (("/file/botfake%3Awrong/photos/file.jpg", 404),
                             ("/file/botfake%3Aproxy/photos/%2e%2e/file.jpg", 400),
                             ("/file/botfake%3Aproxy/photos/%2e%2e%2ffile.jpg", 400),
                             ("/file/botfake%3Aproxy/photos/file.jpg?x=1", 400)):
            with self.subTest(path=path):
                self.assertEqual(self.request(path)[0], status)
        self.open_mock.assert_not_called()

    def test_media_uploads_forward_original_binary_body_and_content_type(self):
        self.upstream_response(b'{"ok": true, "result": {"message_id": 1}}', "application/json")
        for method, field, filename in (("sendDocument", "document", "file.zip"),
                                        ("sendPhoto", "photo", "file.jpg"),
                                        ("sendAudio", "audio", "file.mp3"),
                                        ("sendVoice", "voice", "file.ogg"),
                                        ("sendVideo", "video", "file.mp4"),
                                        ("sendAnimation", "animation", "file.gif"),
                                        ("sendSticker", "sticker", "file.webp"),
                                        ("sendMediaGroup", "attach_file", "file.pdf")):
            with self.subTest(method=method):
                body, headers = self.multipart(field, filename, b"\x00\xff\xfeMedia\r\n\x00")
                status, result = self.request("/botfake:proxy/" + method, body, headers)
                self.assertEqual(status, 200)
                self.assertTrue(json.loads(result)["ok"])
                upstream = self.open_mock.call_args.args[0]
                self.assertEqual(upstream.full_url, "https://api.telegram.org/botfake:tg/" + method)
                self.assertEqual(upstream.data, body)
                self.assertEqual(upstream.get_header("Content-type"), headers["Content-Type"])

    def test_document_above_old_20mb_limit_is_forwarded(self):
        self.upstream_response(b'{"ok": true, "result": {"message_id": 1}}', "application/json")
        body, headers = self.multipart("document", "large.zip", b"x" * 20_000_001)
        self.assertEqual(self.request("/botfake:proxy/sendDocument", body, headers)[0], 200)
        self.assertEqual(self.open_mock.call_args.args[0].data, body)

    def test_oversized_media_and_non_media_requests_still_rejected(self):
        cases = [("/botfake:proxy/sendDocument", "multipart/form-data; boundary=test", 51 * 1024 * 1024 + 1),
                 ("/hook", "application/json", 20_000_001),
                 ("/botfake:proxy/sendMessage", "multipart/form-data; boundary=test", 20_000_001),
                 ("/botfake:wrong/sendDocument", "multipart/form-data; boundary=test", 20_000_001),
                 ("/botfake:proxy/sendDocument", "application/json", 20_000_001)]
        for path, content_type, size in cases:
            with self.subTest(path=path, content_type=content_type):
                status, _ = self.request(path, b"", {"Content-Type": content_type, "Content-Length": str(size)})
                self.assertEqual(status, 413)
        self.open_mock.assert_not_called()

    def test_media_upload_cannot_modify_protected_approval_message(self):
        self.bridge.protected_messages.add((42, 77))
        body, headers = self.multipart("document", "file.zip", b"\x00\xff", {"message_id": "77"})
        self.assertEqual(self.request("/botfake:proxy/sendDocument", body, headers)[0], 403)
        self.open_mock.assert_not_called()

    def test_upstream_media_errors_preserve_bot_api_status(self):
        error_body = b'{"ok": false, "error_code": 400, "description": "file is too big"}'
        self.open_mock.side_effect = urllib.error.HTTPError("redacted", 400, "Bad Request", {}, io.BytesIO(error_body))
        body, headers = self.multipart("document", "file.zip", b"test")
        status, result = self.request("/botfake:proxy/sendDocument", body, headers)
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(result)["description"], "file is too big")


if __name__ == "__main__":
    unittest.main()
