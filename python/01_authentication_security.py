"""Password security, secure hashing, HMAC and one-time passwords. Defensive demonstrations on generated data only."""
import hashlib, hmac, math, os, secrets, struct, time, base64, string
OUT = os.path.join(os.path.dirname(__file__), "..", "results"); lines = []
def say(s=""): print(s); lines.append(s)

say("== Password strength (entropy) ==")
def pool(pw): return sum(n for n, cs in [(26, string.ascii_lowercase), (26, string.ascii_uppercase), (10, string.digits), (32, string.punctuation)] if any(c in cs for c in pw))
def entropy(pw): return len(pw) * math.log2(pool(pw)) if pw else 0
COMMON = {"password", "123456", "qwerty", "letmein", "admin", "welcome", "iloveyou", "password1", "12345678", "abc123"}
for pw in ["password", "Tr0ub4dor&3", "correct horse battery staple", "Xk9#mQ2$vL7!pR4z"]:
    e = entropy(pw); say("%-30s %5.1f bits  %s%s" % (pw, e, "weak" if e < 40 else "fair" if e < 60 else "strong", "  (in common-password list)" if pw.lower() in COMMON else ""))
say("Note: the entropy formula over-rates predictable passwords such as 'Tr0ub4dor&3', which attackers guess by pattern, not by brute force.")

say("\n== Why passwords must be salted and slow to hash ==")
users = ["password1", "letmein", "Xk9#mQ2$vL7!pR4z", "welcome", "qwerty"]
plain = {u: hashlib.sha256(p.encode()).hexdigest() for u, p in zip("abcde", users)}
t0 = time.perf_counter(); cracked = {u: next((w for w in COMMON if hashlib.sha256(w.encode()).hexdigest() == h), None) for u, h in plain.items()}; t_plain = time.perf_counter() - t0
say("Unsalted SHA-256 table: dictionary of %d common passwords cracks %d of %d accounts in %.4f s" % (len(COMMON), sum(v is not None for v in cracked.values()), len(cracked), t_plain))
salted = {u: (s := secrets.token_bytes(16), hashlib.sha256(s + p.encode()).digest()) for u, p in zip("abcde", users)}
say("Same passwords with a random salt each: identical passwords no longer share a hash; precomputed tables are useless")
same_a = hashlib.sha256(b"x" + b"password1").digest(); same_b = hashlib.sha256(b"y" + b"password1").digest(); say("   two users with 'password1' and different salts have equal hashes: %s" % (same_a == same_b))
def bench(f, n): t = time.perf_counter(); [f() for _ in range(n)]; return (time.perf_counter() - t) / n * 1000
s = os.urandom(16)
r = {"SHA-256 (fast, unsuitable)": bench(lambda: hashlib.sha256(b"pw" + s).digest(), 2000), "PBKDF2-HMAC-SHA256, 200k iterations": bench(lambda: hashlib.pbkdf2_hmac("sha256", b"pw", s, 200_000), 3), "scrypt (n=2^14, r=8)": bench(lambda: hashlib.scrypt(b"pw", salt=s, n=2 ** 14, r=8, p=1), 3)}
for k, v in r.items(): say("   %-38s %9.3f ms per guess (about %d guesses per second per core)" % (k, v, 1000 / v))
def hash_pw(pw): s = secrets.token_bytes(16); return s + hashlib.pbkdf2_hmac("sha256", pw.encode(), s, 200_000)
def verify(pw, stored): return hmac.compare_digest(stored[16:], hashlib.pbkdf2_hmac("sha256", pw.encode(), stored[:16], 200_000))
st = hash_pw("S3cure!pass"); say("Verification: right password %s, wrong password %s (constant-time compare used)" % (verify("S3cure!pass", st), verify("guess", st)))

say("\n== HMAC message authentication ==")
mine = hmac.new(b"Jefe", b"what do ya want for nothing?", hashlib.sha256).hexdigest()
say("HMAC-SHA256 test vector from RFC 4231 case 2 matches: %s" % (mine == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"))
key = secrets.token_bytes(32); msg = b"transfer 100 to account 42"; tag = hmac.new(key, msg, hashlib.sha256).digest()
say("Tampered message 'transfer 900 to account 42' accepted: %s" % hmac.compare_digest(tag, hmac.new(key, b"transfer 900 to account 42", hashlib.sha256).digest()))
say("Length-extension: SHA-256(key + msg) is unsafe as a MAC, HMAC is not; always use HMAC.")

say("\n== One-time passwords (HOTP and TOTP) ==")
def hotp(key, counter, digits=6):
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest(); o = h[-1] & 0xF; return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** digits).zfill(digits)
def totp(key, t=None, step=30, digits=6): return hotp(key, int((time.time() if t is None else t) // step), digits)
k = b"12345678901234567890"; rfc4226 = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
say("HOTP matches all 10 RFC 4226 test values: %s" % ([hotp(k, i) for i in range(10)] == rfc4226))
say("TOTP at t=59 (8 digits, SHA-1) matches RFC 6238 value 94287082: %s" % (totp(k, 59, digits=8) == "94287082"))
sec = base64.b32encode(secrets.token_bytes(10)).decode(); say("A new random shared secret for an authenticator app (base32): %s; current code %s" % (sec, totp(base64.b32decode(sec))))
def verify_totp(key, code, window=1, t=None): now = int((time.time() if t is None else t) // 30); return any(hmac.compare_digest(hotp(key, now + d), code) for d in range(-window, window + 1))
say("Code accepted within the +/- 1 step window: %s; a stale code from 5 minutes ago: %s" % (verify_totp(k, totp(k)), verify_totp(k, totp(k, time.time() - 300))))

say("\n== Rate limiting: how it slows online guessing ==")
space = 10 ** 6; say("A 6-digit code has %d possibilities. Without limits an attacker at 1000 tries/s needs at most %.0f minutes. With a lockout after 5 tries per 15 minutes, at most %.0f years." % (space, space / 1000 / 60, space / 5 * 15 / 60 / 24 / 365))
open(os.path.join(OUT, "authentication_security_output.txt"), "w").write("\n".join(lines) + "\n")
