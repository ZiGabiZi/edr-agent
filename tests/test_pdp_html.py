"""
Blocul html: etichetele, referințele externe, contrabanda și blocurile base64.

Testele cheamă direct pdp.html.extract. Combinația care aprinde
html_contrabanda o face motorul; aici se verifică doar fiecare bit.
"""

import unittest

from pdp import html
from pdp.schema import (
    HTML_BLOB,
    HTML_CREATE_OBJECT_URL,
    HTML_DOWNLOAD_ATTRIBUTE,
    HTML_MS_SAVE,
)
from tests.pdp_support import fixture


def _html(text: str) -> dict:
    return dict(html.extract(text.encode()).block)


class HtmlTests(unittest.TestCase):
    def test_the_smuggling_page(self) -> None:
        block = html.extract(fixture("smuggling.html")).block

        self.assertEqual(
            block["smuggling_flags"],
            HTML_BLOB | HTML_CREATE_OBJECT_URL | HTML_DOWNLOAD_ATTRIBUTE,
        )
        # Blocul codat are 8960 de caractere; imaginea data:image/ are 12000 și
        # nu contează.
        self.assertEqual(block["longest_base64_run"], 8960)

    def test_the_plain_page(self) -> None:
        block = html.extract(fixture("plain.html")).block

        self.assertEqual(
            (block["script_tags"], block["iframe_tags"], block["form_tags"]), (2, 1, 1)
        )
        self.assertEqual(block["external_references"], 4)
        self.assertEqual(block["smuggling_flags"], 0)
        self.assertEqual(block["longest_base64_run"], 0)

    def test_save_triggers(self) -> None:
        self.assertEqual(_html("navigator.msSaveOrOpenBlob(b)")["smuggling_flags"], HTML_MS_SAVE)
        for text in ('<a href="x" download>', 'a.setAttribute("download", n)'):
            with self.subTest(text=text):
                self.assertEqual(_html(text)["smuggling_flags"], HTML_DOWNLOAD_ATTRIBUTE)

        self.assertEqual(_html("if (a.download == b) createBlob(x)")["smuggling_flags"], 0)

    def test_only_image_and_font_data_uris_are_excluded(self) -> None:
        run = "Q" * 9000
        self.assertEqual(
            _html(f'<style>src: url(data:font/woff2;base64,{run})</style>')["longest_base64_run"],
            0,
        )
        self.assertEqual(
            _html(f'<a href="data:application/octet-stream;base64,{run}">')["longest_base64_run"],
            9000,
        )


if __name__ == "__main__":
    unittest.main()
