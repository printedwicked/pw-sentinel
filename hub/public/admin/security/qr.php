<?php
/**
 * PW Sentinel — QR codes (no output on include, no dependencies).
 *
 * Byte-mode QR encoder, versions 1-10, EC levels L/M/Q/H. Enough for an
 * enrolment URL (v10-M = 213 bytes). Renders as an inline SVG so the page
 * carries no image route and no library.
 */

/* This file is include-only (devices.php).
   Included, fine. Requested, nothing: a plain 404 instead of an empty 200. */
if (realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    http_response_code(404);
    exit;
}

if (defined('SEC_QR')) { return; }
define('SEC_QR', 1);

/** [ec codewords per block, [[blocks, data codewords per block], ...]] keyed [version][ecl]. */
function sec_qr_blocks(): array {
    static $t = null;
    if ($t !== null) return $t;
    //                L                    M                    Q                       H
    $t = [
        1  => ['L'=>[7,[[1,19]]],          'M'=>[10,[[1,16]]],        'Q'=>[13,[[1,13]]],          'H'=>[17,[[1,9]]]],
        2  => ['L'=>[10,[[1,34]]],         'M'=>[16,[[1,28]]],        'Q'=>[22,[[1,22]]],          'H'=>[28,[[1,16]]]],
        3  => ['L'=>[15,[[1,55]]],         'M'=>[26,[[1,44]]],        'Q'=>[18,[[2,17]]],          'H'=>[22,[[2,13]]]],
        4  => ['L'=>[20,[[1,80]]],         'M'=>[18,[[2,32]]],        'Q'=>[26,[[2,24]]],          'H'=>[16,[[4,9]]]],
        5  => ['L'=>[26,[[1,108]]],        'M'=>[24,[[2,43]]],        'Q'=>[18,[[2,15],[2,16]]],   'H'=>[22,[[2,11],[2,12]]]],
        6  => ['L'=>[18,[[2,68]]],         'M'=>[16,[[4,27]]],        'Q'=>[24,[[4,19]]],          'H'=>[28,[[4,15]]]],
        7  => ['L'=>[20,[[2,78]]],         'M'=>[18,[[4,31]]],        'Q'=>[18,[[2,14],[4,15]]],   'H'=>[26,[[4,13],[1,14]]]],
        8  => ['L'=>[24,[[2,97]]],         'M'=>[22,[[2,38],[2,39]]], 'Q'=>[22,[[4,18],[2,19]]],   'H'=>[26,[[4,14],[2,15]]]],
        9  => ['L'=>[30,[[2,116]]],        'M'=>[22,[[3,36],[2,37]]], 'Q'=>[20,[[4,16],[4,17]]],   'H'=>[24,[[4,12],[4,13]]]],
        10 => ['L'=>[18,[[2,68],[2,69]]],  'M'=>[26,[[4,43],[1,44]]], 'Q'=>[24,[[6,19],[2,20]]],   'H'=>[28,[[6,15],[2,16]]]],
    ];
    return $t;
}

function sec_qr_align(int $v): array {
    static $a = [1=>[], 2=>[6,18], 3=>[6,22], 4=>[6,26], 5=>[6,30],
                 6=>[6,34], 7=>[6,22,38], 8=>[6,24,42], 9=>[6,26,46], 10=>[6,28,50]];
    return $a[$v] ?? [];
}

/* --------------------------------------------------------- GF(256) for RS */

function sec_qr_gf(): array {
    static $g = null;
    if ($g !== null) return $g;
    $exp = array_fill(0, 512, 0); $log = array_fill(0, 256, 0);
    $x = 1;
    for ($i = 0; $i < 255; $i++) { $exp[$i] = $x; $log[$x] = $i; $x <<= 1; if ($x & 0x100) $x ^= 0x11d; }
    for ($i = 255; $i < 512; $i++) $exp[$i] = $exp[$i - 255];
    return $g = ['exp' => $exp, 'log' => $log];
}

function sec_qr_rs_poly(int $n): array {
    $gf = sec_qr_gf();
    $p = [1];
    for ($i = 0; $i < $n; $i++) {
        $q = array_fill(0, count($p) + 1, 0);
        foreach ($p as $j => $c) {
            $q[$j]     ^= $c;
            $q[$j + 1] ^= $gf['exp'][($gf['log'][$c] + $i) % 255];
        }
        $p = $q;
    }
    return $p;                                   // degree n, leading coefficient 1
}

/** Reed-Solomon remainder: $n EC codewords for the data block $data. */
function sec_qr_ec(array $data, int $n): array {
    $gf = sec_qr_gf();
    $gen = sec_qr_rs_poly($n);
    $rem = array_fill(0, $n, 0);
    foreach ($data as $d) {
        $f = $d ^ array_shift($rem);
        $rem[] = 0;
        if ($f !== 0) {
            $lf = $gf['log'][$f];
            for ($i = 0; $i < $n; $i++) {
                $c = $gen[$i + 1];
                if ($c !== 0) $rem[$i] ^= $gf['exp'][($gf['log'][$c] + $lf) % 255];
            }
        }
    }
    return $rem;
}

/* ------------------------------------------------------------- BCH fields */

function sec_qr_bch(int $v, int $poly, int $bits): int {
    $d = $v << $bits;
    $top = 1 << $bits;
    while (true) {
        $h = 0; $t = $d;
        while ($t) { $t >>= 1; $h++; }
        if ($h <= $bits) break;
        $d ^= $poly << ($h - $bits - 1);
    }
    return ($v << $bits) | $d;
}

function sec_qr_format_bits(string $ecl, int $mask): int {
    static $e = ['L' => 1, 'M' => 0, 'Q' => 3, 'H' => 2];
    $v = ($e[$ecl] << 3) | $mask;
    return (sec_qr_bch($v, 0b10100110111, 10)) ^ 0b101010000010010;
}

function sec_qr_version_bits(int $v): int { return sec_qr_bch($v, 0b1111100100101, 12); }

/* ------------------------------------------------------------- the matrix */

/**
 * Encode $text as a QR matrix. Returns [rows of 0/1, size, version] or null
 * when the text does not fit version 10 at the requested level.
 */
function sec_qr_matrix(string $text, string $ecl = 'M'): ?array {
    $blocks = sec_qr_blocks();
    if (!isset($blocks[1][$ecl])) $ecl = 'M';
    $len = strlen($text);

    // smallest version that holds it
    $ver = 0; $spec = null;
    for ($v = 1; $v <= 10; $v++) {
        [$ecCW, $groups] = $blocks[$v][$ecl];
        $dataCW = 0; foreach ($groups as [$nb, $dc]) $dataCW += $nb * $dc;
        $ccBits = $v < 10 ? 8 : 16;
        if ($dataCW * 8 >= 4 + $ccBits + $len * 8) { $ver = $v; $spec = [$ecCW, $groups, $dataCW, $ccBits]; break; }
    }
    if (!$ver) return null;
    [$ecCW, $groups, $dataCW, $ccBits] = $spec;

    /* ---- bit stream ---- */
    $bits = '';
    $put = static function (int $val, int $n) use (&$bits): void {
        for ($i = $n - 1; $i >= 0; $i--) $bits .= (($val >> $i) & 1) ? '1' : '0';
    };
    $put(0b0100, 4);                             // byte mode
    $put($len, $ccBits);
    for ($i = 0; $i < $len; $i++) $put(ord($text[$i]), 8);
    $cap = $dataCW * 8;
    $put(0, min(4, $cap - strlen($bits)));       // terminator
    while (strlen($bits) % 8) $bits .= '0';
    $pad = [0xEC, 0x11]; $p = 0;
    while (strlen($bits) < $cap) { $put($pad[$p++ % 2], 8); }

    $cw = [];
    for ($i = 0; $i < $cap; $i += 8) $cw[] = bindec(substr($bits, $i, 8));

    /* ---- blocks, then interleave ---- */
    $dataB = []; $ecB = []; $o = 0;
    foreach ($groups as [$nb, $dc]) {
        for ($b = 0; $b < $nb; $b++) {
            $d = array_slice($cw, $o, $dc); $o += $dc;
            $dataB[] = $d;
            $ecB[]   = sec_qr_ec($d, $ecCW);
        }
    }
    $stream = [];
    $maxD = 0; foreach ($dataB as $d) $maxD = max($maxD, count($d));
    for ($i = 0; $i < $maxD; $i++) foreach ($dataB as $d) if (isset($d[$i])) $stream[] = $d[$i];
    for ($i = 0; $i < $ecCW; $i++) foreach ($ecB as $e) $stream[] = $e[$i];

    /* ---- function patterns ---- */
    $size = 17 + 4 * $ver;
    $m = array_fill(0, $size, array_fill(0, $size, null));   // null = free
    $set = static function (int $r, int $c, int $v) use (&$m, $size): void {
        if ($r >= 0 && $c >= 0 && $r < $size && $c < $size) $m[$r][$c] = $v;
    };
    $finder = static function (int $r0, int $c0) use ($set): void {
        for ($r = -1; $r <= 7; $r++) for ($c = -1; $c <= 7; $c++) {
            $in = $r >= 0 && $r <= 6 && $c >= 0 && $c <= 6;
            $on = $in && (($r == 0 || $r == 6 || $c == 0 || $c == 6) || ($r >= 2 && $r <= 4 && $c >= 2 && $c <= 4));
            $set($r0 + $r, $c0 + $c, $on ? 1 : 0);
        }
    };
    $finder(0, 0); $finder(0, $size - 7); $finder($size - 7, 0);
    for ($i = 8; $i < $size - 8; $i++) {                      // timing
        $m[6][$i] = $i % 2 === 0 ? 1 : 0;
        $m[$i][6] = $i % 2 === 0 ? 1 : 0;
    }
    foreach (sec_qr_align($ver) as $ar) foreach (sec_qr_align($ver) as $ac) {
        if (($ar <= 8 && $ac <= 8) || ($ar <= 8 && $ac >= $size - 9) || ($ar >= $size - 9 && $ac <= 8)) continue;
        for ($r = -2; $r <= 2; $r++) for ($c = -2; $c <= 2; $c++) {
            $on = max(abs($r), abs($c)) !== 1;
            $m[$ar + $r][$ac + $c] = $on ? 1 : 0;
        }
    }
    $m[$size - 8][8] = 1;                                     // dark module
    // reserve format areas
    for ($i = 0; $i < 9; $i++) { if ($m[8][$i] === null) $m[8][$i] = 0; if ($m[$i][8] === null) $m[$i][8] = 0; }
    for ($i = 0; $i < 8; $i++) { if ($m[8][$size - 1 - $i] === null) $m[8][$size - 1 - $i] = 0; if ($m[$size - 1 - $i][8] === null) $m[$size - 1 - $i][8] = 0; }
    if ($ver >= 7) {                                          // reserve version areas
        for ($i = 0; $i < 6; $i++) for ($j = 0; $j < 3; $j++) {
            $m[$size - 11 + $j][$i] = 0; $m[$i][$size - 11 + $j] = 0;
        }
    }
    $reserved = $m;                                           // non-null = function module

    /* ---- payload, boustrophedon up the columns ---- */
    $bitstr = '';
    foreach ($stream as $b) for ($i = 7; $i >= 0; $i--) $bitstr .= (($b >> $i) & 1) ? '1' : '0';
    $n = strlen($bitstr); $k = 0;
    for ($col = $size - 1; $col > 0; $col -= 2) {
        if ($col === 6) $col = 5;                             // skip the vertical timing line
        for ($i = 0; $i < $size; $i++) {
            $up = (intdiv($size - 1 - $col, 2) % 2) === 0;
            $row = $up ? $size - 1 - $i : $i;
            foreach ([$col, $col - 1] as $c) {
                if ($reserved[$row][$c] !== null) continue;
                $m[$row][$c] = $k < $n ? (int)$bitstr[$k] : 0;
                $k++;
            }
        }
    }

    /* ---- mask: try all 8, keep the lowest penalty ---- */
    $best = null; $bestPen = PHP_INT_MAX; $bestMask = 0;
    for ($mask = 0; $mask < 8; $mask++) {
        $t = $m;
        for ($r = 0; $r < $size; $r++) for ($c = 0; $c < $size; $c++) {
            if ($reserved[$r][$c] !== null) continue;
            $f = match ($mask) {
                0 => ($r + $c) % 2 === 0,
                1 => $r % 2 === 0,
                2 => $c % 3 === 0,
                3 => ($r + $c) % 3 === 0,
                4 => (intdiv($r, 2) + intdiv($c, 3)) % 2 === 0,
                5 => (($r * $c) % 2) + (($r * $c) % 3) === 0,
                6 => ((($r * $c) % 2) + (($r * $c) % 3)) % 2 === 0,
                7 => ((($r + $c) % 2) + (($r * $c) % 3)) % 2 === 0,
            };
            if ($f) $t[$r][$c] ^= 1;
        }
        sec_qr_put_format($t, $size, $ecl, $mask, $ver);
        $pen = sec_qr_penalty($t, $size);
        if ($pen < $bestPen) { $bestPen = $pen; $best = $t; $bestMask = $mask; }
    }
    return ['m' => $best, 'size' => $size, 'version' => $ver, 'mask' => $bestMask, 'ecl' => $ecl];
}

function sec_qr_put_format(array &$m, int $size, string $ecl, int $mask, int $ver): void {
    $f = sec_qr_format_bits($ecl, $mask);
    // bit 14 (most significant) first, both copies
    $c1 = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
    $c2 = [[$size-1,8],[$size-2,8],[$size-3,8],[$size-4,8],[$size-5,8],[$size-6,8],[$size-7,8],
           [8,$size-8],[8,$size-7],[8,$size-6],[8,$size-5],[8,$size-4],[8,$size-3],[8,$size-2],[8,$size-1]];
    for ($i = 0; $i < 15; $i++) {
        $b = ($f >> (14 - $i)) & 1;
        $m[$c1[$i][0]][$c1[$i][1]] = $b;
        $m[$c2[$i][0]][$c2[$i][1]] = $b;
    }
    $m[$size - 8][8] = 1;                                     // dark module
    if ($ver < 7) return;
    $v = sec_qr_version_bits($ver);
    for ($i = 0; $i < 18; $i++) {
        $b = ($v >> $i) & 1;
        $m[$size - 11 + $i % 3][intdiv($i, 3)] = $b;
        $m[intdiv($i, 3)][$size - 11 + $i % 3] = $b;
    }
}

function sec_qr_penalty(array $m, int $size): int {
    $p = 0;
    // 1: runs of 5+
    for ($pass = 0; $pass < 2; $pass++) {
        for ($a = 0; $a < $size; $a++) {
            $run = 1; $prev = -1;
            for ($b = 0; $b < $size; $b++) {
                $v = $pass ? $m[$b][$a] : $m[$a][$b];
                if ($v === $prev) { $run++; } else { if ($run >= 5) $p += 3 + ($run - 5); $run = 1; $prev = $v; }
            }
            if ($run >= 5) $p += 3 + ($run - 5);
        }
    }
    // 2: 2x2 blocks
    for ($r = 0; $r < $size - 1; $r++) for ($c = 0; $c < $size - 1; $c++)
        if ($m[$r][$c] === $m[$r][$c+1] && $m[$r][$c] === $m[$r+1][$c] && $m[$r][$c] === $m[$r+1][$c+1]) $p += 3;
    // 3: finder-like 1:1:3:1:1 with 4 light
    $pat1 = [1,0,1,1,1,0,1,0,0,0,0];
    $pat2 = [0,0,0,0,1,0,1,1,1,0,1];
    for ($r = 0; $r < $size; $r++) for ($c = 0; $c <= $size - 11; $c++) {
        $h = []; $v = [];
        for ($i = 0; $i < 11; $i++) { $h[] = $m[$r][$c+$i]; $v[] = $m[$c+$i][$r]; }
        if ($h === $pat1 || $h === $pat2) $p += 40;
        if ($v === $pat1 || $v === $pat2) $p += 40;
    }
    // 4: dark ratio
    $dark = 0; foreach ($m as $row) foreach ($row as $v) $dark += $v;
    $pct = $dark * 100 / ($size * $size);
    $p += intdiv((int)abs($pct - 50), 5) * 10;
    return $p;
}

/** Inline SVG. $px = module size; $quiet = quiet-zone modules (4 per the spec). */
function sec_qr_svg(string $text, string $ecl = 'M', int $px = 6, int $quiet = 4, string $cls = ''): ?string {
    $q = sec_qr_matrix($text, $ecl);
    if (!$q) return null;
    $n = $q['size']; $d = ($n + $quiet * 2) * $px;
    $path = '';
    for ($r = 0; $r < $n; $r++) {
        $c = 0;
        while ($c < $n) {
            if (!$q['m'][$r][$c]) { $c++; continue; }
            $w = 1;
            while ($c + $w < $n && $q['m'][$r][$c + $w]) $w++;
            $path .= 'M' . (($c + $quiet) * $px) . ' ' . (($r + $quiet) * $px) . 'h' . ($w * $px) . 'v' . $px . 'h-' . ($w * $px) . 'z';
            $c += $w;
        }
    }
    return '<svg xmlns="http://www.w3.org/2000/svg" width="' . $d . '" height="' . $d . '" viewBox="0 0 ' . $d . ' ' . $d . '"'
        . ($cls ? ' class="' . htmlspecialchars($cls) . '"' : '') . ' shape-rendering="crispEdges" role="img">'
        . '<rect width="' . $d . '" height="' . $d . '" fill="#fff"/><path d="' . $path . '" fill="#000"/></svg>';
}
