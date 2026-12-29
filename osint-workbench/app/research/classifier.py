"""Query classifier and open-source search query (dork) builder."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import quote_plus, urlparse

_HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")
_COORD_RE = re.compile(r"^\s*(-?\d{1,2}(?:\.\d+)?)\s*,\s*(-?\d{1,3}(?:\.\d+)?)\s*$")
_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$")


def classify_query(raw_query: str) -> dict[str, Any]:
    """Classify a research query and suggest relevant public OSINT sources."""
    q = (raw_query or "").strip()
    if not q:
        return {"query": "", "kind": "empty", "normalized": "", "suggested_sources": []}

    # 1. URL
    if q.lower().startswith(("http://", "https://")):
        parsed = urlparse(q)
        host = (parsed.hostname or "").lower()
        return {
            "query": q,
            "kind": "url",
            "normalized": q,
            "host": host,
            "suggested_sources": [
                "query_builder",
                "dns",
                "rdap",
                "tls_cert",
                "http_headers",
                "crtsh",
                "wayback",
                "commoncrawl",
            ],
        }

    # 2. IPv4 / IPv6
    try:
        ip = ipaddress.ip_address(q)
        return {
            "query": q,
            "kind": "ip",
            "normalized": str(ip),
            "is_private": ip.is_private or ip.is_loopback or ip.is_link_local,
            "suggested_sources": ["query_builder", "ip_rdap"] if not ip.is_private else ["query_builder"],
        }
    except ValueError:
        pass

    # 3. Cryptographic hash (MD5 / SHA-1 / SHA-256)
    if _HASH_RE.match(q):
        algo = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}[len(q)]
        return {
            "query": q,
            "kind": "hash",
            "hash_algo": algo,
            "normalized": q.lower(),
            "suggested_sources": ["local_hash", "query_builder"],
        }

    # 4. Coordinates "lat, lon"
    m_coord = _COORD_RE.match(q)
    if m_coord:
        lat, lon = float(m_coord.group(1)), float(m_coord.group(2))
        if -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0:
            return {
                "query": q,
                "kind": "coordinates",
                "lat": lat,
                "lon": lon,
                "normalized": f"{lat},{lon}",
                "suggested_sources": ["query_builder", "nominatim", "wikipedia"],
            }

    # 5. Domain name
    if _DOMAIN_RE.match(q):
        dom = q.lower().rstrip(".")
        return {
            "query": q,
            "kind": "domain",
            "normalized": dom,
            "host": dom,
            "suggested_sources": [
                "query_builder",
                "dns",
                "rdap",
                "tls_cert",
                "http_headers",
                "crtsh",
                "wayback",
                "commoncrawl",
            ],
        }

    # 6. General research topic, organization, landmark, or place
    return {
        "query": q,
        "kind": "topic",
        "normalized": q,
        "suggested_sources": [
            "query_builder",
            "searxng",
            "gemini_search",
            "brave_search",
            "google_news_rss",
            "bing_news_rss",
            "social_linkedin",
            "social_facebook",
            "social_instagram",
            "social_tiktok",
            "social_youtube",
            "social_x",
            "profile_linkedin_in",
            "web_bbc",
            "web_forbes",
            "web_imdb",
            "web_goodreads",
            "web_spotify",
            "web_espn",
            "tvmaze_people",
            "musicbrainz_artists",
            "itunes_catalog",
            "openlibrary_authors",
            "thesportsdb_players",
            "clinicaltrials_studies",
            "federalregister_docs",
            "sec_edgar",
            "web_reuters",
            "duckduckgo",
            "wikipedia",
            "wikidata",
            "nominatim",
            "bluesky_actors",
            "gleif",
            "ror_orgs",
            "openalex",
            "crossref",
            "semantic_scholar",
            "orcid",
            "arxiv",
            "pubmed",
            "europepmc",
            "zenodo",
            "github",
            "gitlab",
            "stackoverflow",
            "npm_packages",
            "huggingface",
            "archive_org",
            "openlibrary",
            "wikimedia_commons",
            "hn_algolia",
            "gdelt",
        ],
    }


def _lk(category: str, label: str, query: str, url: str) -> dict[str, str]:
    return {"category": category, "label": label, "query": query, "url": url}


def build_search_links(raw_query: str) -> list[dict[str, str]]:
    """Build copyable global search-engine, social-media, registry & dork links for manual verification (zero scraping)."""
    info = classify_query(raw_query)
    q = info["query"]
    if not q:
        return []
    enc = quote_plus(q)
    quoted = quote_plus(f'"{q}"')
    kind = info["kind"]
    links: list[dict[str, str]] = [
        # ── AI Search Engines (Zero-API Browser Links & Prompts) ───────────
        _lk("AI Search", "Gemini (Open + Copy Prompt)", f"Search the public web with cited sources and summarize key verified facts about: {q}", "https://gemini.google.com/app"),
        _lk("AI Search", "Perplexity", q, f"https://www.perplexity.ai/search?q={enc}"),
        _lk("AI Search", "ChatGPT Search", q, f"https://chatgpt.com/?q={enc}"),
        _lk("AI Search", "You.com", q, f"https://you.com/search?q={enc}"),
        _lk("AI Search", "Phind", q, f"https://www.phind.com/search?q={enc}"),
        _lk("AI Search", "Felo AI Search", q, f"https://felo.ai/search?q={enc}"),
        _lk("AI Search", "Google Web Only (udm=14)", q, f"https://www.google.com/search?udm=14&q={enc}"),
        # ── Global Web Search Engines ──────────────────────────────────────
        _lk("Web Search", "Google Exact", f'"{q}"', f"https://www.google.com/search?q={quoted}"),
        _lk("Web Search", "Google Broad", q, f"https://www.google.com/search?q={enc}"),
        _lk("Web Search", "Google PDF / Docs", f'"{q}" filetype:pdf', f"https://www.google.com/search?q={quote_plus(chr(34) + q + chr(34) + ' filetype:pdf')}"),
        _lk("Web Search", "Google Sheets / Slides", f'"{q}" (filetype:xlsx OR filetype:pptx)', f"https://www.google.com/search?q={quote_plus(chr(34) + q + chr(34) + ' (filetype:xlsx OR filetype:xls OR filetype:pptx OR filetype:ppt OR filetype:docx)')}"),
        _lk("Web Search", "Bing", q, f"https://www.bing.com/search?q={enc}"),
        _lk("Web Search", "DuckDuckGo Exact", f'"{q}"', f"https://duckduckgo.com/?q={quoted}"),
        _lk("Web Search", "Brave Search", q, f"https://search.brave.com/search?q={enc}"),
        _lk("Web Search", "Startpage", q, f"https://www.startpage.com/do/search?q={enc}"),
        _lk("Web Search", "Mojeek", q, f"https://www.mojeek.com/search?q={enc}"),
        _lk("Web Search", "Ecosia", q, f"https://www.ecosia.org/search?q={enc}"),
        _lk("Web Search", "Qwant", q, f"https://www.qwant.com/?q={enc}"),
        _lk("Web Search", "Yahoo Search", q, f"https://search.yahoo.com/search?p={enc}"),
        _lk("Web Search", "Yep", q, f"https://yep.com/web?q={enc}"),
        _lk("Web Search", "Swisscows", q, f"https://swisscows.com/en/web?query={enc}"),
        _lk("Web Search", "MetaGer", q, f"https://metager.org/meta/meta.ger3?eingabe={enc}"),
        _lk("Web Search", "Marginalia", q, f"https://search.marginalia.nu/search?query={enc}"),
        _lk("Web Search", "Wiby", q, f"https://wiby.me/?q={enc}"),
        _lk("Web Search", "Stract", q, f"https://stract.com/search?q={enc}"),
        _lk("Web Search", "Presearch", q, f"https://presearch.com/search?q={enc}"),
        _lk("Web Search", "Ask.com", q, f"https://www.ask.com/web?q={enc}"),
        # ── Regional Search Engines ────────────────────────────────────────
        _lk("Regional", "Yandex", q, f"https://yandex.com/search/?text={enc}"),
        _lk("Regional", "Baidu", q, f"https://www.baidu.com/s?wd={enc}"),
        _lk("Regional", "Naver (KR)", q, f"https://search.naver.com/search.naver?query={enc}"),
        _lk("Regional", "Daum (KR)", q, f"https://search.daum.net/search?q={enc}"),
        _lk("Regional", "Seznam (CZ)", q, f"https://search.seznam.cz/?q={enc}"),
        _lk("Regional", "Sogou (CN)", q, f"https://www.sogou.com/web?query={enc}"),
        _lk("Regional", "360 Search (CN)", q, f"https://www.so.com/s?q={enc}"),
        _lk("Regional", "Yahoo Japan", q, f"https://search.yahoo.co.jp/search?p={enc}"),
        _lk("Regional", "Goo (JP)", q, f"https://search.goo.ne.jp/web.jsp?MT={enc}"),
        _lk("Regional", "Rambler (RU)", q, f"https://nova.rambler.ru/search?query={enc}"),
        # ── Social Media (Manual Public Search Pages) ──────────────────────
        _lk("Social Media", "LinkedIn Search", q, f"https://www.linkedin.com/search/results/all/?keywords={enc}"),
        _lk("Social Media", "X / Twitter", q, f"https://x.com/search?q={enc}&f=top"),
        _lk("Social Media", "Facebook Search", q, f"https://www.facebook.com/search/top?q={enc}"),
        _lk("Social Media", "Instagram Keywords", q, f"https://www.instagram.com/explore/search/keyword/?q={enc}"),
        _lk("Social Media", "TikTok", q, f"https://www.tiktok.com/search?q={enc}"),
        _lk("Social Media", "Threads", q, f"https://www.threads.net/search?q={enc}"),
        _lk("Social Media", "Bluesky", q, f"https://bsky.app/search?q={enc}"),
        _lk("Social Media", "Mastodon.social", q, f"https://mastodon.social/search?q={enc}"),
        _lk("Social Media", "YouTube", q, f"https://www.youtube.com/results?search_query={enc}"),
        _lk("Social Media", "Reddit", q, f"https://www.reddit.com/search/?q={enc}"),
        _lk("Social Media", "Pinterest", q, f"https://www.pinterest.com/search/pins/?q={enc}"),
        _lk("Social Media", "Tumblr", q, f"https://www.tumblr.com/search/{enc}"),
        _lk("Social Media", "Quora", q, f"https://www.quora.com/search?q={enc}"),
        _lk("Social Media", "Medium", q, f"https://medium.com/search?q={enc}"),
        _lk("Social Media", "Substack", q, f"https://substack.com/search/{enc}"),
        _lk("Social Media", "Lemmy World", q, f"https://lemmy.world/search?q={enc}"),
        _lk("Social Media", "Twitch", q, f"https://www.twitch.tv/search?term={enc}"),
        _lk("Social Media", "Vimeo", q, f"https://vimeo.com/search?q={enc}"),
        _lk("Social Media", "Dailymotion", q, f"https://www.dailymotion.com/search/{enc}"),
        _lk("Social Media", "VK", q, f"https://vk.com/search?c%5Bq%5D={enc}"),
        _lk("Social Media", "Weibo", q, f"https://s.weibo.com/weibo?q={enc}"),
        _lk("Social Media", "Zhihu", q, f"https://www.zhihu.com/search?q={enc}"),
        _lk("Social Media", "Douban", q, f"https://www.douban.com/search?q={enc}"),
        _lk("Social Media", "Bilibili", q, f"https://search.bilibili.com/all?keyword={enc}"),
        _lk("Social Media", "Odysee", q, f"https://odysee.com/$/search?q={enc}"),
        _lk("Social Media", "SepiaSearch (PeerTube)", q, f"https://sepiasearch.org/search?search={enc}"),
        # ── Indexed Platform Dorks (Google site:) ──────────────────────────
        _lk("Platform Dorks", "LinkedIn Profiles (site:)", f'site:linkedin.com/in "{q}"', f"https://www.google.com/search?q={quote_plus('site:linkedin.com/in ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "Facebook (site:)", f'site:facebook.com "{q}"', f"https://www.google.com/search?q={quote_plus('site:facebook.com ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "Instagram (site:)", f'site:instagram.com "{q}"', f"https://www.google.com/search?q={quote_plus('site:instagram.com ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "X / Twitter (site:)", f'site:x.com "{q}"', f"https://www.google.com/search?q={quote_plus('site:x.com ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "TikTok (site:)", f'site:tiktok.com "{q}"', f"https://www.google.com/search?q={quote_plus('site:tiktok.com ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "Threads (site:)", f'site:threads.net "{q}"', f"https://www.google.com/search?q={quote_plus('site:threads.net ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "Telegram Public (site:t.me)", f'site:t.me "{q}"', f"https://www.google.com/search?q={quote_plus('site:t.me ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "WhatsApp Channels (site:)", f'site:whatsapp.com/channel "{q}"', f"https://www.google.com/search?q={quote_plus('site:whatsapp.com/channel ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "YouTube (site:)", f'site:youtube.com "{q}"', f"https://www.google.com/search?q={quote_plus('site:youtube.com ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "Reddit (site:)", f'site:reddit.com "{q}"', f"https://www.google.com/search?q={quote_plus('site:reddit.com ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "Medium (site:)", f'site:medium.com "{q}"', f"https://www.google.com/search?q={quote_plus('site:medium.com ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "Substack (site:)", f'site:substack.com "{q}"', f"https://www.google.com/search?q={quote_plus('site:substack.com ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "Pinterest (site:)", f'site:pinterest.com "{q}"', f"https://www.google.com/search?q={quote_plus('site:pinterest.com ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "Quora (site:)", f'site:quora.com "{q}"', f"https://www.google.com/search?q={quote_plus('site:quora.com ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "Linktree (site:linktr.ee)", f'site:linktr.ee "{q}"', f"https://www.google.com/search?q={quote_plus('site:linktr.ee ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "GitHub (site:)", f'site:github.com "{q}"', f"https://www.google.com/search?q={quote_plus('site:github.com ' + chr(34) + q + chr(34))}"),
        _lk("Platform Dorks", "GitLab (site:)", f'site:gitlab.com "{q}"', f"https://www.google.com/search?q={quote_plus('site:gitlab.com ' + chr(34) + q + chr(34))}"),
        # ── Creative, Audio & Media ────────────────────────────────────────
        _lk("Creative", "Flickr", q, f"https://www.flickr.com/search/?text={enc}"),
        _lk("Creative", "Unsplash", q, f"https://unsplash.com/s/photos/{enc}"),
        _lk("Creative", "Pexels", q, f"https://www.pexels.com/search/{enc}/"),
        _lk("Creative", "Wikimedia Commons", q, f"https://commons.wikimedia.org/w/index.php?search={enc}"),
        _lk("Creative", "Behance", q, f"https://www.behance.net/search/projects/{enc}"),
        _lk("Creative", "Dribbble", q, f"https://dribbble.com/search/{enc}"),
        _lk("Creative", "DeviantArt", q, f"https://www.deviantart.com/search?q={enc}"),
        _lk("Creative", "SoundCloud", q, f"https://soundcloud.com/search?q={enc}"),
        _lk("Creative", "Bandcamp", q, f"https://bandcamp.com/search?q={enc}"),
        _lk("Creative", "Spotify", q, f"https://open.spotify.com/search/{enc}"),
        _lk("Creative", "Last.fm", q, f"https://www.last.fm/search?q={enc}"),
        _lk("Creative", "Goodreads", q, f"https://www.goodreads.com/search?q={enc}"),
        _lk("Creative", "Letterboxd", q, f"https://letterboxd.com/search/{enc}/"),
        _lk("Creative", "IMDb", q, f"https://www.imdb.com/find/?q={enc}"),
        # ── Code, Developers & Packages ────────────────────────────────────
        _lk("Code & Dev", "GitHub Repos", q, f"https://github.com/search?q={enc}&type=repositories"),
        _lk("Code & Dev", "GitHub Users", q, f"https://github.com/search?q={enc}&type=users"),
        _lk("Code & Dev", "GitLab", q, f"https://gitlab.com/search?search={enc}"),
        _lk("Code & Dev", "Codeberg", q, f"https://codeberg.org/explore/repos?q={enc}"),
        _lk("Code & Dev", "Stack Overflow", q, f"https://stackoverflow.com/search?q={enc}"),
        _lk("Code & Dev", "Hacker News", q, f"https://hn.algolia.com/?q={enc}"),
        _lk("Code & Dev", "DEV Community", q, f"https://dev.to/search?q={enc}"),
        _lk("Code & Dev", "PyPI", q, f"https://pypi.org/search/?q={enc}"),
        _lk("Code & Dev", "npm", q, f"https://www.npmjs.com/search?q={enc}"),
        _lk("Code & Dev", "Crates.io", q, f"https://crates.io/search?q={enc}"),
        _lk("Code & Dev", "Docker Hub", q, f"https://hub.docker.com/search?q={enc}"),
        _lk("Code & Dev", "Hugging Face", q, f"https://huggingface.co/models?search={enc}"),
        _lk("Code & Dev", "Kaggle", q, f"https://www.kaggle.com/search?q={enc}"),
        # ── Academic & Research ────────────────────────────────────────────
        _lk("Academic", "Google Scholar", q, f"https://scholar.google.com/scholar?q={enc}"),
        _lk("Academic", "OpenAlex", q, f"https://openalex.org/works?filter=default.search%3A{enc}"),
        _lk("Academic", "Semantic Scholar", q, f"https://www.semanticscholar.org/search?q={enc}"),
        _lk("Academic", "CrossRef", q, f"https://search.crossref.org/?q={enc}"),
        _lk("Academic", "ORCID", q, f"https://orcid.org/orcid-search/search?searchQuery={enc}"),
        _lk("Academic", "arXiv", q, f"https://arxiv.org/search/?query={enc}&searchtype=all"),
        _lk("Academic", "PubMed", q, f"https://pubmed.ncbi.nlm.nih.gov/?term={enc}"),
        _lk("Academic", "Europe PMC", q, f"https://europepmc.org/search?query={enc}"),
        _lk("Academic", "DOAJ", q, f"https://doaj.org/search/articles?source=%7B%22query%22%3A%7B%22query_string%22%3A%7B%22query%22%3A%22{enc}%22%7D%7D%7D"),
        _lk("Academic", "Zenodo", q, f"https://zenodo.org/search?q={enc}"),
        _lk("Academic", "DBLP", q, f"https://dblp.org/search?q={enc}"),
        _lk("Academic", "CORE", q, f"https://core.ac.uk/search?q={enc}"),
        _lk("Academic", "BASE Search", q, f"https://www.base-search.net/Search/Results?lookfor={enc}"),
        _lk("Academic", "ResearchGate", q, f"https://www.researchgate.net/search?q={enc}"),
        # ── Knowledge & Archives ───────────────────────────────────────────
        _lk("Archive", "Wikipedia", q, f"https://en.wikipedia.org/w/index.php?search={enc}"),
        _lk("Archive", "Wikidata", q, f"https://www.wikidata.org/w/index.php?search={enc}"),
        _lk("Archive", "Wiktionary", q, f"https://en.wiktionary.org/w/index.php?search={enc}"),
        _lk("Archive", "Internet Archive", q, f"https://archive.org/search?query={enc}"),
        _lk("Archive", "Open Library", q, f"https://openlibrary.org/search?q={enc}"),
        _lk("Archive", "Library of Congress", q, f"https://www.loc.gov/search/?q={enc}"),
        _lk("Archive", "Europeana", q, f"https://www.europeana.eu/en/search?query={enc}"),
        _lk("Archive", "WolframAlpha", q, f"https://www.wolframalpha.com/input?i={enc}"),
        # ── Companies, Patents & Public Records ────────────────────────────
        _lk("Companies", "OpenCorporates", q, f"https://opencorporates.com/companies?q={enc}"),
        _lk("Companies", "GLEIF LEI Registry", q, f"https://search.gleif.org/#/search/simpleSearch={enc}"),
        _lk("Companies", "ROR Organizations", q, f"https://ror.org/search?query={enc}"),
        _lk("Companies", "SEC EDGAR", q, f"https://www.sec.gov/edgar/search/#/q={enc}"),
        _lk("Companies", "UK Companies House", q, f"https://find-and-update.company-information.service.gov.uk/search?q={enc}"),
        _lk("Companies", "Google Patents", q, f"https://patents.google.com/?q={enc}"),
        _lk("Companies", "Espacenet Patents", q, f"https://worldwide.espacenet.com/patent/search?q={enc}"),
        _lk("Companies", "Crunchbase", q, f"https://www.crunchbase.com/discover/organization.companies?q={enc}"),
        _lk("Companies", "World Bank Data", q, f"https://data.worldbank.org/indicator?q={enc}"),
        # ── News & Fact-Checking ───────────────────────────────────────────
        _lk("News", "Google News", q, f"https://news.google.com/search?q={enc}"),
        _lk("News", "Bing News", q, f"https://www.bing.com/news/search?q={enc}"),
        _lk("News", "Reuters", q, f"https://www.reuters.com/site-search/?query={enc}"),
        _lk("News", "AP News", q, f"https://apnews.com/search?q={enc}"),
        _lk("News", "BBC", q, f"https://www.bbc.co.uk/search?q={enc}"),
        _lk("News", "Al Jazeera", q, f"https://www.aljazeera.com/search/{enc}"),
        _lk("News", "Ground News", q, f"https://ground.news/interest/{enc}"),
        _lk("News", "Snopes", q, f"https://www.snopes.com/?s={enc}"),
        # ── Maps & Geospatial ──────────────────────────────────────────────
        _lk("Maps", "OpenStreetMap", q, f"https://www.openstreetmap.org/search?query={enc}"),
        _lk("Maps", "Google Maps", q, f"https://www.google.com/maps/search/{enc}"),
        _lk("Maps", "Bing Maps", q, f"https://www.bing.com/maps?q={enc}"),
        _lk("Maps", "Yandex Maps", q, f"https://yandex.com/maps/?text={enc}"),
        _lk("Maps", "Wikimapia", q, f"https://wikimapia.org/#lang=en&search={enc}"),
    ]
    if kind in ("domain", "url"):
        host = info.get("host") or q
        eh = quote_plus(host)
        links.extend(
            [
                _lk("Domain", "Wayback Machine Archive", host, f"https://web.archive.org/web/*/{host}"),
                _lk("Domain", "crt.sh Certificate Logs", host, f"https://crt.sh/?q=%25.{eh}"),
                _lk("Domain", "Google site: Index", f"site:{host}", f"https://www.google.com/search?q={quote_plus('site:' + host)}"),
                _lk("Domain", "Shodan Host Search", f"hostname:{host}", f"https://www.shodan.io/search?query={quote_plus('hostname:' + host)}"),
                _lk("Domain", "Censys Search", host, f"https://search.censys.io/search?resource=hosts&q={eh}"),
                _lk("Domain", "URLScan.io Public", host, f"https://urlscan.io/search/#domain%3A{eh}"),
                _lk("Domain", "Security Headers Check", host, f"https://securityheaders.com/?q={eh}&followRedirects=on"),
            ]
        )
    elif kind == "hash":
        links.extend(
            [
                _lk("Threat Intel", "VirusTotal Hash", q, f"https://www.virustotal.com/gui/search/{enc}"),
                _lk("Threat Intel", "MalwareBazaar", q, f"https://bazaar.abuse.ch/browse.php?search=sha256%3A{enc}"),
            ]
        )
    elif kind == "coordinates":
        lat, lon = info["lat"], info["lon"]
        links.extend(
            [
                _lk("Maps", "OpenStreetMap Pin", f"{lat},{lon}", f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=15/{lat}/{lon}"),
                _lk("Maps", "Google Maps Pin", f"{lat},{lon}", f"https://www.google.com/maps?q={lat},{lon}"),
            ]
        )
    elif kind == "ip":
        links.extend(
            [
                _lk("Infra", "Shodan IP", q, f"https://www.shodan.io/host/{enc}"),
                _lk("Infra", "Censys IP", q, f"https://search.censys.io/hosts/{enc}"),
                _lk("Infra", "AbuseIPDB", q, f"https://www.abuseipdb.com/check/{enc}"),
                _lk("Infra", "BGP Hurricane Electric", q, f"https://bgp.he.net/ip/{enc}"),
                _lk("Infra", "RIPE / RDAP Lookup", q, f"https://rdap.org/ip/{enc}"),
            ]
        )
    return links
