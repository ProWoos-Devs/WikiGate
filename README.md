# WikiGate

WikiGate is a MediaWiki extension that protects a wiki from distributed crawler swarms. While a storm lasts, an anonymous page view first receives a tiny page that checks the browser can run JavaScript and keep a cookie. A browser passes in well under a second and the reader does not have to do anything. A crawler that only downloads HTML never reaches MediaWiki, so it costs a fraction of a normal page view.

Outside a storm WikiGate does nothing at all.

## Why

Per-address rate limits do not help against a swarm that uses a hundred thousand addresses and asks for one page from each. What those clients have in common is that they do not behave like a browser. WikiGate asks for that one proof, and only when the wiki is actually in trouble.

- Readers with JavaScript pass automatically and keep a signed pass for a day.
- Readers without JavaScript get a "Continue to the page" button.
- Logged-in users receive a pass from MediaWiki and are not checked again.
- Search engine crawlers are recognized by the address ranges their operators publish, never by user agent.
- Only page views (`index.php`, `GET` or `HEAD`, `action=view`) are checked. Editing, the API, `load.php`, feeds, diffs and history are left alone.
- Observe mode logs what would have been challenged without changing any response, so it can be measured first.

The check page downloads one small script from the wiki, and only that script carries what is needed to build the pass. Scrapers that run a headless browser but block every sub-request, a common way to save bandwidth, therefore fail too.

WikiGate is not a CAPTCHA and does not stop a crawler that drives a real browser. It is meant for the common case of bulk HTML scrapers.

## Requirements

MediaWiki 1.39 or later, PHP 8.0 or later. APCu is optional and only used to cap the no-JavaScript button.

## Installation

Download the extension into `extensions/WikiGate` and add to `LocalSettings.php`:

```php
wfLoadExtension( 'WikiGate' );
$wgWikiGateMode = 'observe';
$wgWikiGateLoadThreshold = 8;
$wgWikiGateLogFile = '/var/log/mediawiki/wikigate.log';
```

Watch the log through a busy period, then switch `$wgWikiGateMode` to `'enforce'`.

### When is it a storm

Any of these turns the gate on:

| Setting | Meaning |
|---|---|
| `$wgWikiGateLoadThreshold` | The 1 or 5 minute load average of the server reaches this value. Pick something clearly above a normal busy day, for example twice the number of CPU cores. `0` disables it. |
| `$wgWikiGateStateFile` | A JSON file written by your own detector, `{"state":"storm","through":1790000000}`. `through` is the Unix time the detector last looked. The file is ignored once it is older than `$wgWikiGateStateMaxAge` seconds (default 180), so a dead detector never leaves the gate on. |
| `$wgWikiGateAlways` | `true` keeps the gate on permanently. |
| `$wgWikiGateTestIps` | Addresses that always see a storm and are checked even when they are on the allow list, for trying the gate yourself. |

### Search engines

```php
$wgWikiGateRangesFile = "$wgCacheDirectory/wikigate-ranges.json";
```

Then run this once, and weekly from cron:

```sh
php maintenance/run.php WikiGate:updateCrawlerRanges
```

It downloads the ranges published by Google, Bing, Apple and DuckDuckGo. A failed download keeps the previous file. Other addresses that must never be checked (monitors, your own servers) go in `$wgWikiGateAllowIps`, as addresses or CIDR ranges.

### Running before MediaWiki boots

By default the gate runs when the extension is registered, which is early but after `LocalSettings.php` and the autoloader. To refuse a request before almost any MediaWiki code runs, call it from the top of `LocalSettings.php` instead:

```php
<?php
require_once __DIR__ . '/extensions/WikiGate/includes/Gate.php';
MediaWiki\Extension\WikiGate\Gate::run( [
	'mode' => 'enforce',
	'secret' => 'a long random string of your own',
	'loadThreshold' => 8,
	'rangesFile' => '/var/cache/mediawiki/wikigate-ranges.json',
	'logFile' => '/var/log/mediawiki/wikigate.log',
	'lang' => 'en',
] );
```

Keep `wfLoadExtension( 'WikiGate' );` further down. The keys are the setting names without the `$wgWikiGate` prefix and with a lower-case first letter. In this form the `$wgWikiGate...` variables are ignored and `secret` is required.

## Settings

| Setting | Default | |
|---|---|---|
| `$wgWikiGateMode` | `'observe'` | `'off'`, `'observe'` or `'enforce'` |
| `$wgWikiGateSecret` | `null` | Signing secret. `null` derives one from `$wgSecretKey`. Wikis that share readers across domains do not need to share it. |
| `$wgWikiGatePassLifetime` | `86400` | Seconds a pass is valid |
| `$wgWikiGateBindIp` | `true` | A pass only works from the network it was issued to (/16 for IPv4, /48 for IPv6). A reader who changes network is checked again, silently. |
| `$wgWikiGateCookieName` | `'wikigate_pass'` | |
| `$wgWikiGateClientIpHeader` | `null` | `$_SERVER` key with the client address when PHP sees a trusted proxy in `REMOTE_ADDR`, for example `'HTTP_X_REAL_IP'`. Only set it if the proxy overwrites that header. |
| `$wgWikiGateStatus` | `200` | HTTP status of the check page |
| `$wgWikiGateFormPerMinute` | `30` | Passes per minute through the no-JavaScript button (needs APCu). `0` removes the cap. |
| `$wgWikiGateLang` | `null` | Language of the check page (`en` and `es` are built in). `null` uses `$wgLanguageCode`. |
| `$wgWikiGateMessages` | `[]` | Your own texts: `title`, `checking`, `continue`, `button`, `cookies`, `busy` |

## Page caches in front of MediaWiki

The check page is sent with `Cache-Control: no-store`, `X-Accel-Expires: 0` and `X-Robots-Tag: noindex`, and the button answers with a `Set-Cookie`. nginx `fastcgi_cache` and Varnish do not store either with those headers unless they are configured to ignore them. If your cache ignores `Cache-Control`, make sure it still honors `X-Accel-Expires` or excludes responses that carry `X-Robots-Tag: noindex`.

A cached article is served by the cache to everyone, crawlers included, without reaching PHP. That is intended. The gate only guards the expensive path.

If the web server applies its own rate limit to anonymous views, a reader who has passed the check can still be refused by that limit. Consider counting requests that carry the pass cookie in a separate, larger bucket.

## The log

One JSON line per decision taken during a storm. No addresses, URLs or cookie values are written.

```json
{"at":1790000000,"mode":"enforce","decision":"challenge","trigger":"load","us":212}
{"at":1790000001,"mode":"enforce","decision":"pass","trigger":"load","via":"cookie","kind":"j","fresh":1,"us":95}
```

`decision` is `challenge`, `would_challenge` (observe mode), `script` (a check page downloaded its script) or `pass`. `via` says why a request passed: `cookie`, `allow`, `crawler` or `form`. `kind` is `j` for a JavaScript pass, `f` for the button and `u` for a logged-in user. `fresh` marks the first request after a pass was issued, which makes it a count of completed checks. `us` is the time the gate took, in microseconds.

```sh
jq -r '[.decision, .via // "-"] | @tsv' wikigate.log | sort | uniq -c
```

## Limits

- A pass can be copied to another client on the same network until it expires.
- With `$wgWikiGateBindIp` on, the page, its script and the reload must come from the same network. That is what defeats crawlers that send every request through a different proxy. A reader whose connection really does change address between those requests is asked again and can use the button.
- The check proves JavaScript and cookies, nothing more. A headless browser passes.
- Clients without cookies cannot pass. They see a message asking to allow them.
- In observe mode nothing is issued, so the log shows how often the rule would apply, not how many readers would complete the check.

## Tests

```sh
php tests/gate-test.php          # gate logic, plain PHP
python3 tests/integration.py     # MediaWiki + nginx page cache in Docker, needs Node.js
```

The integration test passes on MediaWiki 1.39.17, 1.43.12 and 1.46.3. To run it against another version, set `WIKIGATE_TEST_IMAGE`, for example `WIKIGATE_TEST_IMAGE=mediawiki:1.43-fpm-alpine`.

## License

GPL-2.0-or-later. Developed by [ProWoos](https://prowoos.com).
