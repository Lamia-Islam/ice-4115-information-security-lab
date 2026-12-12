"""Log analysis, intrusion detection rules, a firewall rule engine, integrity checking and risk scoring.
All logs and traffic are generated synthetically by this script."""
import collections, datetime as dt, hashlib, ipaddress, os, random
OUT = os.path.join(os.path.dirname(__file__), "..", "results"); lines = []
def say(s=""): print(s); lines.append(s)
rng = random.Random(11); t0 = dt.datetime(2026, 1, 15, 9, 0, 0)

say("== 1. Brute-force detection in a synthetic SSH log ==")
log = []
for i in range(300): log.append((t0 + dt.timedelta(seconds=rng.randint(0, 3600)), rng.choice(["10.0.0.5", "10.0.0.6", "10.0.0.7", "192.168.1.20"]), "alice" if rng.random() < .5 else "bob", rng.random() < .93))
for i in range(80): log.append((t0 + dt.timedelta(seconds=1200 + i * 3), "203.0.113.45", rng.choice(["root", "admin", "alice", "test"]), False))
for i in range(25): log.append((t0 + dt.timedelta(seconds=2400 + i * 40), "198.51.100.9", "alice", False))
log.append((t0 + dt.timedelta(seconds=2500), "203.0.113.45", "alice", True))
log.sort(); say("Generated %d log lines (%d failures)." % (len(log), sum(not x[3] for x in log)))
def detect(log, window=60, threshold=10):
    by = collections.defaultdict(list)
    for ts, ip, user, ok in log:
        if not ok: by[ip].append(ts)
    alerts = []
    for ip, times in by.items():
        for i in range(len(times)):
            j = i
            while j < len(times) and (times[j] - times[i]).total_seconds() <= window: j += 1
            if j - i >= threshold: alerts.append((ip, j - i, times[i])); break
    return alerts
for ip, n, ts in detect(log): say("ALERT fast brute force: %-15s %d failures within 60 s starting %s" % (ip, n, ts.time()))
slow = detect(log, window=3600, threshold=20); say("Slow brute force (20 failures within 1 hour): %s" % [(ip, n) for ip, n, _ in slow])
cred = [(ts, ip) for (ts, ip, u, ok) in log if ok and ip == "203.0.113.45"]; say("Possible compromise: %s had a successful login at %s after its failed attempts" % (cred[0][1], cred[0][0].time()) if cred else "no success after failures")
say("Normal users (10.0.0.x) raise no alert: %s" % all(not a[0].startswith("10.") for a in detect(log, 60, 10)))

say("\n== 2. Port-scan detection on synthetic flow records ==")
flows = [("10.0.0.5", "10.0.0.20", rng.choice([22, 80, 443]), t0 + dt.timedelta(seconds=i * 20)) for i in range(40)] + [("203.0.113.77", "10.0.0.20", p, t0 + dt.timedelta(seconds=600 + p * .05)) for p in range(1, 1025)]
ports = collections.defaultdict(set)
for src, dst, port, _ in flows: ports[src].add(port)
for src, ps in ports.items(): say("%-15s touched %4d distinct ports%s" % (src, len(ps), "   <- ALERT port scan" if len(ps) > 50 else ""))

say("\n== 3. Signature-based detection ==")
SIGS = [("SQL injection", r"(?i)(union\s+select|or\s+1=1|--\s*$|;\s*drop\s+table)"), ("Path traversal", r"\.\./"), ("XSS", r"(?i)<script"), ("Shellshock-style", r"\(\)\s*\{")]
import re
reqs = ["GET /index.html", "GET /search?q=books", "GET /item?id=5 UNION SELECT password FROM users", "GET /download?f=../../etc/passwd", "GET /c?x=<script>alert(1)</script>", "GET /login?user=a' OR 1=1 --", "GET /about"]
for r in reqs: hit = [n for n, rx in SIGS if re.search(rx, r)]; say("%-58s %s" % (r, "ALERT: " + ", ".join(hit) if hit else "ok"))
say("Limitation: signatures miss encoded or obfuscated payloads (for example %27 for a quote), so they complement input validation rather than replace it.")

say("\n== 4. Firewall rule engine (first match wins, default deny) ==")
RULES = [("allow", "tcp", "0.0.0.0/0", 80), ("allow", "tcp", "0.0.0.0/0", 443), ("allow", "tcp", "10.0.0.0/24", 22), ("deny", "tcp", "0.0.0.0/0", 23), ("allow", "udp", "10.0.0.0/24", 53)]
def fw(proto, src, port):
    for act, p, net, prt in RULES:
        if p == proto and prt == port and ipaddress.ip_address(src) in ipaddress.ip_network(net): return act
    return "deny (default)"
for pk in [("tcp", "8.8.8.8", 443), ("tcp", "10.0.0.5", 22), ("tcp", "8.8.8.8", 22), ("tcp", "10.0.0.5", 23), ("udp", "10.0.0.9", 53), ("udp", "8.8.8.8", 53), ("tcp", "1.2.3.4", 3389)]: say("%-4s from %-9s to port %-4d -> %s" % (pk[0], pk[1], pk[2], fw(*pk)))

say("\n== 5. File integrity monitoring and a hash chain ==")
files = {"/etc/app.conf": b"debug=false\nport=443\n", "/bin/tool": b"\x7fELF...", "/etc/hosts": b"127.0.0.1 localhost\n"}
baseline = {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}; files["/etc/app.conf"] = b"debug=true\nport=443\n"; files["/etc/backdoor"] = b"nc -l 4444"
say("Changed: %s; new: %s; deleted: %s" % ([k for k in baseline if k in files and hashlib.sha256(files[k]).hexdigest() != baseline[k]], [k for k in files if k not in baseline], [k for k in baseline if k not in files]))
def chain(entries):
    prev, out = "0" * 64, []
    for e in entries: prev = hashlib.sha256((prev + e).encode()).hexdigest(); out.append(prev)
    return out
ev = ["login alice", "sudo ls", "delete report.pdf"]; good = chain(ev); bad = chain(["login alice", "sudo ls", "view report.pdf"])
say("Tamper-evident log: final hash %s... changes to %s... if the last entry is edited; editing an old entry changes every hash after it: %s" % (good[-1][:12], bad[-1][:12], chain(["login mallory"] + ev[1:])[1] != good[1]))
def merkle(leaves):
    lvl = [hashlib.sha256(x).digest() for x in leaves]
    while len(lvl) > 1:
        if len(lvl) % 2: lvl.append(lvl[-1])
        lvl = [hashlib.sha256(lvl[i] + lvl[i + 1]).digest() for i in range(0, len(lvl), 2)]
    return lvl[0].hex()
blocks = [b"block-%d" % i for i in range(5)]; r1 = merkle(blocks); blocks[3] = b"tampered"; say("Merkle root of 5 blocks: %s...; after changing one block: %s..." % (r1[:12], merkle(blocks)[:12]))

say("\n== 6. Risk assessment (likelihood x impact, scale 1 to 5) ==")
risks = [("Phishing leads to credential theft", 5, 4), ("Unpatched web server exploited", 4, 5), ("Laptop lost or stolen", 3, 3), ("Insider copies customer data", 2, 5), ("Power outage in server room", 3, 2), ("Ransomware on file server", 3, 5)]
for name, l, i in sorted(risks, key=lambda r: -r[1] * r[2]): s = l * i; say("%-38s L=%d I=%d score %2d  %s" % (name, l, i, s, "HIGH" if s >= 15 else "MEDIUM" if s >= 8 else "LOW"))
say("Treatment options for each: avoid, reduce (controls), transfer (insurance), accept. Controls here would include MFA, patching, disk encryption, least privilege, offline backups.")
open(os.path.join(OUT, "detection_and_defence_output.txt"), "w").write("\n".join(lines) + "\n")
