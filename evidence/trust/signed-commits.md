# Signed commits: not yet

Honest answer: commits so far are pushed through the GitHub API
by my tooling and are not GPG/SSH signed. GitHub shows them as
unverified. I will not pretend otherwise.

What you can check instead today: release checksums in
`SHA256SUMS`, the hash-chained audit log the proxies write, and
signed policy bundles inside the tool (`--sign-policy`, HMAC -
shared secret, not public key).

Next step on my side: set up SSH commit signing and turn on
required signed commits for main. Until that lands, treat the
checksums file in the release as the reference, and tell me if
it ever disagrees with the repo.
