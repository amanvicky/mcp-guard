# CI

`.github/workflows/tests.yml` runs the test suite on Python
3.10/3.11/3.12, the bench, and `node --check app.js` on every
push and pull request. A copy lives at
`examples/github-actions-tests.yml` so you can read it even if
the workflow has not been enabled yet.

Note: my push tooling may not have the `workflows` permission,
so the file landing in the repo and Actions actually running are
two different things. Check the Actions tab; if there are no
runs, the workflow file is ready but not yet active, and the
badge would be a lie - so there is no badge until runs exist.
