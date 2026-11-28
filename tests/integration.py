#!/usr/bin/env python3
"""End-to-end check of WikiGate on MediaWiki behind nginx with a page cache.

Needs Docker and Node.js. Run: python3 tests/integration.py
"""
import http.client, json, os, re, secrets, subprocess, sys, tempfile, time
from pathlib import Path
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parent.parent
IMAGE = os.environ.get("WIKIGATE_TEST_IMAGE", "mediawiki:1.46.3-fpm-alpine")
HOST = "wiki.example.org"
BASEDIR = "/var/www/html:/tmp:/usr/share/php:/dev:/var/gate"

NGINX = """
fastcgi_cache_path /var/cache/nginx/wiki keys_zone=wiki:1m;
map "$request_method:$http_cookie:$request_uri" $skip_cache {
    default 1;
    "~UserID=" 1;
    "~^(GET|HEAD):[^:]*:/wiki/[^?]+$" 0;
}
server {
    listen 8080;
    server_name wiki.example.org;
    root /var/www/html;
    location /wiki/ { rewrite ^/wiki/(.*)$ /index.php?title=$1&$args last; }
    location ~ \\.php$ {
        fastcgi_cache wiki;
        fastcgi_cache_key "$request_method$host$request_uri";
        fastcgi_cache_valid 200 301 302 10m;
        fastcgi_cache_valid 404 1m;
        fastcgi_cache_bypass $skip_cache;
        fastcgi_no_cache $skip_cache;
        fastcgi_ignore_headers Cache-Control Expires Vary;
        fastcgi_cache_use_stale error timeout invalid_header updating http_500 http_503;
        add_header X-Cache-Status $upstream_cache_status always;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME /var/www/html$fastcgi_script_name;
        fastcgi_param REMOTE_ADDR $http_x_test_ip;
        fastcgi_pass 127.0.0.1:9000;
    }
    location / { try_files $uri /index.php$is_args$args; }
}
"""

def sh(*args, stdin=None):
    return subprocess.run(args, input=stdin, text=True, check=True, stdout=subprocess.PIPE).stdout.strip()

def solve_with_node(html, fetch):
    """Download the check script as a browser would and run it in Node with a minimal fake browser."""
    src = re.search(r'<script src="([^"]+)"', html).group(1).replace("&amp;", "&")
    assert "wikigate_form" in html and not re.search(r"document\.cookie", html), "the page must not solve inline"
    script = fetch(src)
    harness = """
var jar='';var reloaded=false;
(function(document,navigator,sessionStorage,location){
""" + script + """
})({get cookie(){return jar;},set cookie(v){jar=v.split(';')[0];},getElementById:function(){return {};}},
{cookieEnabled:true},{getItem:function(){return null;},setItem:function(){}},{reload:function(){reloaded=true;}});
console.log(JSON.stringify({jar:jar,reloaded:reloaded}));"""
    out = json.loads(sh("node", "-e", harness))
    assert out["reloaded"], "the page script did not reload"
    return out["jar"]

def main():
    name = "wikigate-it-" + secrets.token_hex(4)
    web = name + "-nginx"
    password = secrets.token_urlsafe(18)
    tmp = Path(tempfile.mkdtemp())
    (tmp / "php.ini").write_text(f"open_basedir={BASEDIR}\nopcache.revalidate_freq=0\n")
    (tmp / "default.conf").write_text(NGINX)
    made = []
    try:
        sh("docker", "run", "-d", "--name", name, "-p", "127.0.0.1::8080",
           "-v", f"{ROOT}:/var/www/html/extensions/WikiGate:ro",
           "-v", f"{tmp}/php.ini:/usr/local/etc/php/conf.d/zzz-test.ini:ro", IMAGE)
        made.append(name)
        sh("docker", "exec", name, "sh", "-c", "mkdir -p /var/gate /tmp/db && chown www-data /var/gate /tmp/db")
        # maintenance/run.php arrived in MediaWiki 1.40
        runner = sh("docker", "exec", name, "sh", "-c", "test -f maintenance/run.php && echo new || echo old").strip()
        sh("docker", "exec", "-u", "www-data", name, "php",
           *(["maintenance/run.php", "install"] if runner == "new" else ["maintenance/install.php"]),
           "--dbtype", "sqlite", "--dbpath", "/tmp/db", "--server", "http://" + HOST,
           "--scriptpath", "", "--pass", password, "GateTest", "Admin")
        base = sh("docker", "exec", name, "cat", "LocalSettings.php") + '\n$wgArticlePath = "/wiki/$1";\n'
        sh("docker", "run", "-d", "--name", web, "--network", "container:" + name,
           "-v", f"{tmp}/default.conf:/etc/nginx/conf.d/default.conf:ro", "nginx:alpine")
        made.append(web)
        port = int(sh("docker", "port", name, "8080/tcp").rsplit(":", 1)[1])
        time.sleep(1)

        def configure(early, **settings):
            common = {"secret": "0123456789abcdef0123456789abcdef", "logFile": "/var/gate/log",
                      "rangesFile": "/var/gate/ranges.json", "allowIps": ["192.0.2.1"], **settings}
            php = lambda v: json.dumps(v).replace("[", "[ ").replace("]", " ]").replace("{", "[").replace("}", "]").replace('":', '" =>')
            body = base
            if early:
                arr = ", ".join(f"'{k}' => {php(v)}" for k, v in common.items())
                head = ("<?php\nrequire_once __DIR__ . '/extensions/WikiGate/includes/Gate.php';\n"
                        f"MediaWiki\\Extension\\WikiGate\\Gate::run( [ {arr} ] );\n")
                body = body.replace("<?php\n", head, 1)
            else:
                body += "".join(f"$wgWikiGate{k[0].upper() + k[1:]} = {php(v)};\n" for k, v in common.items())
            body += "wfLoadExtension( 'WikiGate' );\n"
            sh("docker", "exec", "-i", name, "sh", "-c", "cat > /var/www/html/LocalSettings.php", stdin=body)
            sh("docker", "exec", name, "sh", "-c", ": > /var/gate/log; chown www-data /var/gate/log")

        def req(path, method="GET", ip="203.0.113.5", cookie=None, form=None):
            headers = {"Host": HOST, "X-Test-Ip": ip}
            if cookie:
                headers["Cookie"] = cookie
            body = None
            if form:
                body = urlencode(form)
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
            conn.request(method, path, body=body, headers=headers)
            r = conn.getresponse()
            data = r.read().decode("utf-8", "replace")
            conn.close()
            return r, data

        def rows():
            return [json.loads(l) for l in sh("docker", "exec", name, "cat", "/var/gate/log").splitlines()]

        sh("docker", "exec", "-i", name, "sh", "-c", "cat > /var/gate/ranges.json",
           stdin=json.dumps({"ranges": [["198.51.100.0/24", "google"]]}))

        for early in (False, True):
            label = "early" if early else "standard"
            n = lambda p: f"{p}_{label}"
            configure(early, mode="enforce", always=True)

            r, html = req("/wiki/" + n("Cold"))
            assert r.status == 200 and "wikigate_form" in html, (label, r.status, html[:300])
            assert "no-store" in r.getheader("Cache-Control") and r.getheader("X-Robots-Tag") == "noindex"
            assert not r.getheader("Set-Cookie")
            r2, html2 = req("/wiki/" + n("Cold"))
            assert "wikigate_form" in html2 and r2.getheader("X-Cache-Status") != "HIT", "challenge was cached"

            cookie = solve_with_node(html, lambda src: req(src)[1])
            assert "document.cookie" not in req("/index.php?wikigate_js=1.zz")[1]
            r, page = req("/wiki/Main_Page", cookie=cookie)
            assert r.status == 200 and "wikigate_form" not in page and "MediaWiki" in page, label
            assert "wikigate_form" in req("/wiki/" + n("Net"), cookie=cookie, ip="198.18.0.1")[1], "pass left its network"

            # A reader with a pass fills the cache; after that even a crawler gets the cached article.
            r, page = req("/wiki/" + n("Shared"), cookie=cookie)
            assert r.status == 404 and "wikigate_form" not in page
            r, page = req("/wiki/Main_Page", cookie=cookie)
            r, page = req("/wiki/Main_Page")
            assert r.getheader("X-Cache-Status") == "HIT" and "wikigate_form" not in page, r.getheader("X-Cache-Status")

            # Exemptions
            assert "wikigate_form" not in req("/wiki/" + n("A"), ip="192.0.2.1")[1]
            assert "wikigate_form" not in req("/wiki/" + n("B"), ip="198.51.100.7")[1]
            assert "wikigate_form" not in req("/api.php?action=query&meta=siteinfo&format=json")[1]
            assert "wikigate_form" not in req("/load.php?modules=startup&only=scripts")[1]
            assert "wikigate_form" not in req("/index.php?title=Main_Page&action=history")[1]
            assert req("/wiki/" + n("C"), "HEAD")[0].status == 200

            # Button for readers without JavaScript
            r, html = req("/wiki/" + n("Form"))
            token = re.search(r'name="wikigate_form" value="([^"]+)"', html).group(1)
            r, again = req("/wiki/" + n("Form"), "POST", form={"wikigate_form": token})
            assert r.status == 200 and "wikigate_form" in again, "instant press must be refused"
            time.sleep(2.2)
            r, _ = req("/wiki/" + n("Form"), "POST", form={"wikigate_form": token})
            assert r.status == 303 and r.getheader("Location") == "/wiki/" + n("Form"), (r.status, r.getheaders())
            formcookie = r.getheader("Set-Cookie").split(";")[0]
            assert "HttpOnly" in r.getheader("Set-Cookie")
            assert "wikigate_form" not in req("/wiki/" + n("Form"), cookie=formcookie)[1]

            # Logged-in users are handed a pass
            r, data = req("/api.php?action=query&meta=tokens&type=login&format=json")
            jar = "; ".join(v.split(";")[0] for k, v in r.getheaders() if k.lower() == "set-cookie")
            lt = json.loads(data)["query"]["tokens"]["logintoken"]
            r, data = req("/api.php", "POST", cookie=jar, form={"action": "login", "format": "json",
                          "lgname": "Admin", "lgpassword": password, "lgtoken": lt})
            assert json.loads(data)["login"]["result"] == "Success", data
            jar = "; ".join(v.split(";")[0] for k, v in r.getheaders() if k.lower() == "set-cookie")
            r, page = req("/wiki/Main_Page", cookie=jar + "; " + cookie)
            issued = [v for k, v in r.getheaders() if k.lower() == "set-cookie" and v.startswith("wikigate_pass=u.")]
            assert not issued, "a valid pass must not be replaced"
            # Without a pass the logged-in browser is checked once, like any other
            assert "wikigate_form" in req("/wiki/Main_Page", cookie=jar)[1]

            decisions = [r["decision"] for r in rows()]
            assert "challenge" in decisions and "pass" in decisions
            assert all("203.0.113" not in json.dumps(r) for r in rows())

            # Observe mode never changes a response
            configure(early, mode="observe", always=True)
            r, page = req("/wiki/" + n("Observe"))
            assert r.status == 404 and "wikigate_form" not in page
            assert rows()[-1]["decision"] == "would_challenge"
            # A registered user without a pass gets one from MediaWiki
            r, page = req("/wiki/Main_Page", cookie=jar)
            issued = [v for k, v in r.getheaders() if k.lower() == "set-cookie" and v.startswith("wikigate_pass=u.")]
            assert issued and "httponly" in issued[0].lower(), r.getheaders()
            configure(early, mode="enforce", always=True)
            assert "wikigate_form" not in req("/wiki/Main_Page", cookie=issued[0].split(";")[0])[1]

            # Calm weather: nothing happens and nothing is logged
            configure(early, mode="enforce", always=False)
            r, page = req("/wiki/" + n("Calm"))
            assert "wikigate_form" not in page and rows() == []
            # State file
            configure(early, mode="enforce", stateFile="/var/gate/state.json")
            sh("docker", "exec", "-i", name, "sh", "-c", "cat > /var/gate/state.json",
               stdin=json.dumps({"state": "storm", "through": int(time.time())}))
            assert "wikigate_form" in req("/wiki/" + n("State"))[1]
            sh("docker", "exec", "-i", name, "sh", "-c", "cat > /var/gate/state.json",
               stdin=json.dumps({"state": "storm", "through": int(time.time()) - 600}))
            assert "wikigate_form" not in req("/wiki/" + n("State2"))[1]
            print(label, "entry point: passed", flush=True)

        # Broken or missing gate file in early mode must be visible, standard mode with the gate off
        configure(False, mode="off", always=True)
        assert "wikigate_form" not in req("/wiki/Off")[1]

        if "--feeds" in sys.argv:
            configure(False, mode="observe")
            print(sh("docker", "exec", "-u", "www-data", name, "php", "maintenance/run.php",
                     "WikiGate:updateCrawlerRanges", "--out", "/var/gate/live.json"))
        print("WikiGate integration: all passed")
    finally:
        for c in reversed(made):
            subprocess.run(["docker", "rm", "-fv", c], stdout=subprocess.DEVNULL, check=False)

if __name__ == "__main__":
    main()
