
# Serve

Sometimes I have a directory full of files and I just want to *serve* them. Nothing fancy, nothing bloated, just **serve** my files over HTTP or HTTPS.  

Yes, you can use `python -m http.server -port 80`, but sometimes I want HTTPS without begging a CA for a cert. So this just generates one on the fly. It’s fake, it’s self-signed, but it’s TLS and the browser stops nagging about “insecure HTTP.”

# Files

- `main.go` — the only file that matters.  
- `go build -o serve main.go` — compile it.  
- Drop `serve` in your `$PATH` and run it. It serves the current working directory.

# Command Line Arguments

- `serve` → HTTP on 80 and HTTPS on 443  
- `serve http https` → same as above (default)  
- `serve http` → HTTP only on 80  
- `serve https` → HTTPS only on 443  
- `serve http:8080` → HTTP on 8080  
- `serve https:44333` → HTTPS on 44333  
- `serve http:9000 https:10000` → HTTP on 9000 and HTTPS on 10000  

# Why low numbered ports?

Because that’s what real servers use, and this tool isn’t interested in humoring ancient ARPANET baggage. The idea that ports under 1024 are “privileged” made sense back when people thought a port number *was* an identity. Today it’s nothing but a vestigial kernel check pretending to confer authority. TLS, configs, and certs define authenticity now, not port numbers. This is just one more bureaucratic fossil that wastes your time.

# Should you use this in production?

Absolutely not. This is for local testing.
