# Dependencies: none at runtime

- Python side: standard library only. `pyproject.toml` lists no
  `dependencies`. Build time needs setuptools>=61, nothing else.
- Page side: plain HTML/CSS/JS, no CDN, no fonts, no trackers.
  Open `index.html` from disk and it works offline.
- SBOM (CycloneDX) is in `sbom.cdx.json` - the component list is
  empty because there is nothing third-party to list.

Check: `grep -A3 dependencies pyproject.toml` and view-source on
the demo page. If a future version adds a dependency, this file
and the SBOM should change in the same commit.
