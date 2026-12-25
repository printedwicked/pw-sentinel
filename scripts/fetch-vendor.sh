#!/bin/sh
# Fetches the third-party browser libraries the Views page's attack globe uses into
# hub/public/admin/security/vendor/ (served from your own origin, so no CDN sees who loads the page).
# globe.gl (MIT), topojson-client (ISC), world-atlas countries-110m (ISC).
set -eu
cd "$(dirname "$0")/../hub/public/admin/security/vendor"
curl -fsSLo globe.gl.min.js        https://unpkg.com/globe.gl@2.34.4/dist/globe.gl.min.js
curl -fsSLo topojson-client.min.js https://unpkg.com/topojson-client@3.1.0/dist/topojson-client.min.js
curl -fsSLo countries-110m.json    https://unpkg.com/world-atlas@2.0.2/countries-110m.json
ls -l
