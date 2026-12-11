import io
import json
import ssl
import unittest
import urllib.error
import urllib.request
from unittest import mock

import run


def response(body=b"{}"):
    return io.BytesIO(body)


class CertificateFallbackTests(unittest.TestCase):
    def setUp(self):
        run._SSL_FALLBACK_WARNED = False

    def test_valid_certificate_does_not_warn_or_retry(self):
        with mock.patch("run.urllib.request.urlopen", return_value=response()) as open_url, \
                mock.patch("run.log") as log:
            self.assertEqual(run._http(urllib.request.Request("https://example.com/")), "{}")
        open_url.assert_called_once_with(mock.ANY, context=run.CTX, timeout=15)
        self.assertIs(open_url.call_args.kwargs["context"], run.CTX)
        log.assert_not_called()

    def test_certificate_failure_warns_once_and_retries_without_verification(self):
        error = urllib.error.URLError(ssl.SSLCertVerificationError(
            "certificate has expired"))
        req = urllib.request.Request(
            "https://example.com/path?ticket=secret-token")
        with mock.patch("run.urllib.request.urlopen",
                        side_effect=[error, response(b"ok")]) as open_url, \
                mock.patch("run.log") as log:
            self.assertEqual(run._http(req), "ok")
        self.assertEqual(open_url.call_count, 2)
        self.assertIs(open_url.call_args_list[0].kwargs["context"], run.CTX)
        self.assertIs(open_url.call_args_list[1].kwargs["context"],
                      run.SSL_FALLBACK_CTX)
        self.assertEqual(run.SSL_FALLBACK_CTX.verify_mode, ssl.CERT_NONE)
        self.assertFalse(run.SSL_FALLBACK_CTX.check_hostname)
        log.assert_called_once()
        self.assertIn("证书验证失败", log.call_args.args[0])
        self.assertIn("example.com/path", log.call_args.args[0])
        self.assertNotIn("secret-token", log.call_args.args[0])

        # 后续失败只静默回退，避免重试循环刷屏。
        with mock.patch("run.urllib.request.urlopen",
                        side_effect=[error, response()]) as open_url, \
                mock.patch("run.log") as log:
            run._http(req)
        self.assertEqual(open_url.call_count, 2)
        log.assert_not_called()

    def test_string_certificate_failure_is_retried(self):
        error = urllib.error.URLError(
            "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
        with mock.patch("run.urllib.request.urlopen",
                        side_effect=[error, response()]), mock.patch("run.log"):
            self.assertEqual(run._http(urllib.request.Request("https://example.com/")), "{}")

    def test_other_network_errors_are_not_retried(self):
        error = urllib.error.URLError(TimeoutError("timed out"))
        with mock.patch("run.urllib.request.urlopen", side_effect=error) as open_url, \
                mock.patch("run.log") as log:
            with self.assertRaises(run.NetworkError):
                run._http(urllib.request.Request("https://example.com/"))
        open_url.assert_called_once()
        log.assert_not_called()

    def test_fallback_failure_is_reported_as_network_error(self):
        error = urllib.error.URLError(ssl.SSLCertVerificationError(
            "certificate has expired"))
        with mock.patch("run.urllib.request.urlopen", side_effect=[error, error]), \
                mock.patch("run.log"):
            with self.assertRaises(run.NetworkError):
                run._http(urllib.request.Request("https://example.com/"))

    def test_fdm_api_uses_custom_fallback_opener(self):
        client = object.__new__(run.FdmClient)
        client.opener = mock.Mock()
        client.ssl_fallback_opener = mock.Mock()
        body = json.dumps({"code": "0", "datas": {"ok": True}}).encode()
        client.opener.open.side_effect = urllib.error.URLError(
            ssl.SSLCertVerificationError("hostname mismatch"))
        client.ssl_fallback_opener.open.return_value = response(body)
        with mock.patch("run.log") as log:
            self.assertEqual(client.api("/test", {}), {"ok": True})
        client.opener.open.assert_called_once()
        client.ssl_fallback_opener.open.assert_called_once()
        log.assert_called_once()


if __name__ == "__main__":
    unittest.main()
