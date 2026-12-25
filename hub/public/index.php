<?php
// A stand-in for "your site": every request to it is logged and scored by the prepended
// includes/sec/seclog.php. Try /index.php?q=1'+union+select+1-- and watch the dashboard.
header('Content-Type: text/html; charset=utf-8');
?><!doctype html><html lang="en"><head><meta charset="utf-8"><title>Watched site</title></head>
<body style="font:16px/1.5 system-ui;max-width:40em;margin:3em auto;padding:0 1em">
<h1>This page is watched by PW Sentinel</h1>
<p>Every request here is logged, tagged and scored. The dashboard is at
<code>/admin/security/?key=&lt;dash_token&gt;</code>.</p>
</body></html>
