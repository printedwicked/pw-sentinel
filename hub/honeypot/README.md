# Honey domain

A **dark domain**: a hostname that has never served anything real, serves nothing real, and
reports every request to the hub as an attack. Nobody legitimate asks it for anything, so what
reaches it is signal: scanners, exploit kits, credential stuffers.

It serves no imitation login screens and no fake secrets, and it never reads or keeps a value
anyone types. It records the *shape* of a request (path family, method, posted field names,
body size, a few headers), answers a plain 404/403, and hands the shape to the site agent.

On the hub (`includes/sec/honey.php`) every event from a honeypot site is tagged `honey`, the
address is blocked fleet-wide for `honey_block_days`, reported to AbuseIPDB when
`abuseipdb_report` is on, and the capture shows up on the **Honey** page.

## Install

1. Hub: Sites page, **+ add a site**, tick **honeypot**. Note the install command.
2. Point a throwaway hostname at a document root holding `public/` from this folder.
3. Install the site agent for that document root (the command from step 1, or by hand as in
   `docs/site-agent.md`) and keep the agent in `'mode' => 'observe'`: the honeypot refuses
   nothing itself; the hub blocks elsewhere.

The path families in `public/index.php` are a generic example. Write your own.

## Choosing the domain

Something never used, never linked, never in an email. Do not reuse a hostname that was once a
real site (old links would be false positives), and put your own addresses in the hub's
`trusted_ips`: your own checks will trip it otherwise.
