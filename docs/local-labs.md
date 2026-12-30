# Scanning local lab targets

The scanner is designed for targets you control. Two standard practice
labs work well. Both run locally in Docker, so no third-party system is
touched.

## OWASP Juice Shop

[OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) is a
deliberately insecure web application maintained by OWASP for security
training.

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
# in another terminal:
web-vuln-scanner scan http://127.0.0.1:3000
```

Notes:

- Juice Shop is a single-page JavaScript application. This scanner does
  not render JavaScript, so it will mainly exercise the entry page,
  security headers, cookies, and sensitive paths. That limitation is
  itself a useful lesson: real assessments combine automated scanning
  with manual testing in the browser.
- The API endpoints Juice Shop calls from the browser are not crawled.

## DVWA (Damn Vulnerable Web Application)

[DVWA](https://github.com/digininja/DVWA) is a classic PHP/MySQL
training application with server-rendered pages and forms, which this
scanner crawls well.

```bash
docker run --rm -it -p 4280:80 ghcr.io/digininja/dvwa:latest
# open http://127.0.0.1:4280, log in (admin / password),
# click "Create / Reset Database", then set security level to Low
web-vuln-scanner scan http://127.0.0.1:4280
```

Notes:

- DVWA requires login for most pages; without a session the scanner
  sees the login page and public pages. Authenticated scanning is a
  planned improvement (see README).
- Set DVWA's security level to **Low** for the reflected XSS and SQL
  injection exercises, then raise it and re-scan to see findings
  disappear as defences are added.

## Safety rules for any target

1. Only scan systems you own or have **written permission** to test.
2. Localhost and private-network targets are allowed by default;
   anything else requires the explicit `--authorized` flag.
3. Treat reports as sensitive: they describe weaknesses in a real
   system. The `reports/` directory is git-ignored for this reason.
