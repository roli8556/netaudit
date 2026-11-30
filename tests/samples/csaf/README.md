# CSAF samples

Real Cisco security advisories in CSAF format, from https://www.cisco.com/.well-known/csaf/ (public data),
downloaded 2026-11-30. Used by the advisories tests, so they never need the internet.

- `cisco-sa-iosxe-tls-dos-tvgldezl.json`: as published (IOS XE only, 180 affected versions).
- `cisco-sa-ios-http-dos-sbv8xrpl-trimmed.json`: CUT DOWN from the published file (455 KB, 1100 affected
  versions). Only the first 3 versions of each product family ("IOS" and "Cisco IOS XE Software") are kept,
  and every list of product IDs (known_affected, scores, remediations) is cut to those 6. Everything else is
  as published.
