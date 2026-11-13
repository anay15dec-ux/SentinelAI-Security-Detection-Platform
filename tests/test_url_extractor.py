"""Tests for URL extraction from raw text and HTML markup."""

from url_security.url_extractor import extract_all_urls, extract_urls_from_html, extract_urls_from_text


def test_extract_urls_from_plain_text():
    sample = "Please visit https://legit-site.org and also check http://test.com/path?arg=1 for updates."
    urls = extract_urls_from_text(sample)
    assert "https://legit-site.org" in urls
    assert "http://test.com/path?arg=1" in urls
    assert len(urls) == 2


def test_extract_urls_from_html_markup():
    html = """
    <html>
      <body>
        <p>Click <a href="https://example.com/welcome">here</a> to sign in.</p>
        <img src="http://cdn.example.com/tracker.png" />
        <form action="http://phish-target.tk/collect"></form>
      </body>
    </html>
    """
    urls = extract_urls_from_html(html)
    assert "https://example.com/welcome" in urls
    assert "http://cdn.example.com/tracker.png" in urls
    assert "http://phish-target.tk/collect" in urls


def test_deduplicate_urls():
    text = "Visit https://google.com or click https://google.com again."
    urls = extract_all_urls(text=text)
    assert len(urls) == 1
    assert urls[0] == "https://google.com"
