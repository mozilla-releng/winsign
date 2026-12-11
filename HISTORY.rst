History
=======

Unreleased
----------
* rfc3161 timestamps: validate the TSA response (HTTP status, PKI status, and
  that the token is for the data we sent), add a request timeout, and raise
  ``winsign.timestamp.TimestampError`` on failure
* rfc3161 timestamps: ``timestamp_url`` may be a list of servers, tried in
  order until one succeeds
* verify: use the hash algorithm from the timestamp token, and report rfc3161
  and old timestamp results as ``timestamp_rfc3161`` and ``timestamp_old``
* cli: add ``--timestamp-url``

2.3.0 (2026-02-25)
------------------
* improved PEM loading by using the cryptography library (#44)
* modernized packaging with hatch and uv
* added support for osslsigncode 2.6+
* removed support for python < 3.11; added support for python 3.14

2.2.4 (2022-05-24)
------------------
* minor changes to rfc3161 timestamps

2.2.3 (2021-11-26)
------------------
* make timestampfile an argument to sign_file and use with -untrusted

2.2.2 (2021-10-20)
------------------
* make CAfile an argument to sign_file
* small tweaks to readme, history, version number

2.2.0 (2021-10-13)
------------------
* Added support for osslsigncode 2.1+ (required -CAfile cli)
* updated documentation for packaging and ownership

2.1.0 (2021-07-14)
------------------
* Added support for MSIX/APPX signing

2.0.0 (2019-10-17)
------------------
* Breaking API: Some functions are now async. In particular, the top-level
  `sign_file` function is now an async function.
* Restructured module layout
* Added docs

1.3.0 (2019-09-12)
------------------

* Fixed old style timestamp generation
* Added signature verification code
* Removed autograph support. Client code can implement their own autograph
  signing hooks for `winsign.sign.sign_file`

1.2.0 (2019-09-10)
------------------

* Updated logging so that is_signed doesn't produce error logs when files aren't signed

1.1.0 (2019-09-05)
------------------

* Added is_signed method to check if files are signed


1.0.0 (2019-08-30)
------------------

* First release
