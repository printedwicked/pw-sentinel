<?php
/**
 * PW Sentinel — trust tiers.
 *
 * A device's tier decides what its VPN node may reach. The hub writes the tier onto
 * the node as a VPN control server tag through the VPN control server API, and vpn/policy.example.hujson
 * grants access by tag. Changing a tier is one API call; the policy never changes.
 *
 *   trusted     the owner's machines: everything their own devices reach, plus admin ports
 *   member      PW Guard DNS, the Sentinel agent gateway and the intranet page on the server
 *   guest       PW Guard DNS only; joins ephemeral, so it disappears when it goes offline
 *   quarantine  nothing at all, effective as soon as the VPN control server pushes the policy
 *   NULL        untiered: the node keeps the access its VPN control server user/group gives it
 *
 * Posture demotion: a 'trusted' Windows machine whose agent reports the firewall or
 * Defender real-time as failed is applied as 'member' until both hold again.
 *
 * Note: once the VPN control server tags a node, the node is owned by its tag rather than its user.
 * Going back to "untiered" needs the device to log in to the VPN again.
 */

const SEC_TRUST_TIERS = ['trusted', 'member', 'guest', 'quarantine'];
const SEC_HS_TAGGED_USER = 2147455555;                       // the VPN control server's pseudo-user that owns every tagged node
const SEC_TRUST_ADOPT_PENDING = 'tier check pending: the VPN control server did not answer, retrying at next check-in';   // trust_note while first-contact adoption awaits the VPN control server

function sec_trust_migrated(PDO $db): bool {
    static $ok = null;
    if ($ok !== null) return $ok;
    try { $db->query('SELECT trust, trust_applied FROM sec_fleet_devices LIMIT 0'); return $ok = true; }
    catch (\Throwable $e) { return $ok = false; }
}

/** the VPN control server REST call. Returns [http code, decoded body|null]. */
function sec_hs_api(array $cfg, string $method, string $path, ?array $body = null): array {
    $server = rtrim((string)($cfg['vpn_control_url'] ?? 'https://vpn.example.com'), '/');
    $keyFile = (string)($cfg['vpn_api_key_file'] ?? '/etc/pw-sentinel/vpn-api.key');
    $api = is_readable($keyFile) ? trim((string)file_get_contents($keyFile)) : '';
    if ($api === '') return [0, null];
    $ch = curl_init($server . $path);
    $opt = [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 15, CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $api, 'Content-Type: application/json']];
    if ($body !== null) $opt[CURLOPT_POSTFIELDS] = json_encode($body, JSON_UNESCAPED_SLASHES);
    curl_setopt_array($ch, $opt);
    $raw = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    return [$code, is_string($raw) ? json_decode($raw, true) : null];
}

/**
 * The VPN control server node of a card: ['id', 'name', 'user', 'ips', 'tags'] or null. By node id when the
 * card has one, else by given name (unique in the VPN control server), else by a hostname
 * only one node has: a shared hostname names nobody, and tagging the wrong phone is worse.
 */
function sec_trust_node(array $cfg, string $name, ?bool &$answered = null, int $nodeId = 0, string $ip = ''): ?array {
    $answered = false;
    if ($name === '' && $nodeId <= 0 && $ip === '') return null;
    [$code, $j] = sec_hs_api($cfg, 'GET', '/api/v1/node');
    if ($code !== 200 || !is_array($j['nodes'] ?? null)) return null;
    $answered = true;                                   // the API answered; null below = no such node
    $name = strtolower($name);
    $given = null; $hosts = [];
    foreach ($j['nodes'] as $n) {
        if ($nodeId > 0) { if ((int)($n['id'] ?? 0) === $nodeId) return sec_trust_node_row($n); continue; }
        if ($ip !== '') { if (in_array($ip, (array)($n['ipAddresses'] ?? []), true)) return sec_trust_node_row($n); continue; }
        if (strtolower((string)($n['givenName'] ?? '')) === $name) $given = $n;
        elseif (strtolower((string)($n['name'] ?? '')) === $name) $hosts[] = $n;
    }
    if (!$given && count($hosts) === 1) $given = $hosts[0];
    return $given ? sec_trust_node_row($given) : null;
}

function sec_trust_node_row(array $n): array {
    $tags = [];
    foreach (['tags', 'forcedTags', 'validTags'] as $k) if (is_array($n[$k] ?? null)) $tags = array_merge($tags, $n[$k]);
    return ['id' => (string)($n['id'] ?? ''), 'name' => (string)($n['givenName'] ?? '') ?: (string)($n['name'] ?? ''),
            'user' => (int)($n['user']['id'] ?? 0), 'ips' => (array)($n['ipAddresses'] ?? []), 'tags' => array_values(array_unique($tags))];
}

/** The tier to apply now, after posture demotion: [tier|null, note|null]. */
function sec_trust_effective(array $dev): array {
    $want = $dev['trust'] ?? null;
    if ($want !== 'trusted') return [$want, null];
    $st = $dev['policy_state'] ?? null;
    if (is_string($st)) $st = json_decode($st, true);
    if (!is_array($st)) return [$want, null];
    $bad = [];
    foreach (['firewall' => 'firewall', 'defender_rt' => 'Defender'] as $k => $label) {
        if (str_starts_with((string)($st[$k] ?? ''), 'failed')) $bad[] = $label;
    }
    return $bad ? ['member', 'demoted to member: ' . implode(' + ', $bad) . ' failing'] : [$want, null];
}

/**
 * Bring the node's tags in line with the device's tier. Cheap when nothing changed (no API
 * call unless the effective tier differs from what was last applied, or $force).
 * Returns ['ok' => bool, 'applied' => tier|null, 'note' => ?string, 'err' => ?string].
 */
function sec_trust_sync(PDO $db, int $id, bool $force = false): array {
    if (!sec_trust_migrated($db)) return ['ok' => false, 'err' => 'database schema is out of date (reload hub/schema/schema.sql)'];
    $dev = sec_dev_get($db, $id);
    if (!$dev) return ['ok' => false, 'err' => 'no such device'];
    [$eff, $note] = sec_trust_effective($dev);
    if ($eff === null) return ['ok' => true, 'applied' => $dev['trust_applied'] ?? null, 'note' => null];
    if (!$force && ($dev['trust_applied'] ?? null) === $eff && ($dev['trust_note'] ?? null) === $note) {
        return ['ok' => true, 'applied' => $eff, 'note' => $note];
    }
    $node = (string)($dev['vpn_node'] ?? '');
    if ($node === '') return ['ok' => false, 'err' => 'no VPN node linked to this device'];
    $cfg = sec_cfg();
    $hs = sec_trust_node($cfg, $node, $answered, (int)($dev['vpn_node_id'] ?? 0));
    if (!$hs) return ['ok' => false, 'err' => 'the VPN control server has no node named ' . $node . ' (or the hub has no the VPN control server API key)'];
    // keep any non-tier tags (tag:server etc.), replace the tier tag
    $keep = array_values(array_filter($hs['tags'], fn($t) => !in_array(substr((string)$t, 4), SEC_TRUST_TIERS, true)));
    $tags = array_values(array_unique(array_merge($keep, ['tag:' . $eff])));
    [$code] = sec_hs_api($cfg, 'POST', '/api/v1/node/' . rawurlencode($hs['id']) . '/tags', ['tags' => $tags]);
    if ($code !== 200) {
        sec_dev_audit($db, $id, 'trust_failed', "vpn-control http $code setting tag:$eff on $node");
        return ['ok' => false, 'err' => 'the VPN control server refused the tag (http ' . $code . ') — is tag:' . $eff . ' in policy.hujson tagOwners?'];
    }
    $db->prepare('UPDATE sec_fleet_devices SET trust_applied = ?, trust_applied_at = NOW(), trust_note = ? WHERE id = ?')->execute([$eff, $note, $id]);
    sec_dev_audit($db, $id, 'trust', "$node → tag:$eff" . ($note ? " ($note)" : ''));
    return ['ok' => true, 'applied' => $eff, 'note' => $note];
}

/**
 * A node that joined with a pre-tagged invite key already carries its tier, but an agent's
 * device row is created on first contact without looking at the invite. Read the tier off
 * the node once and record it as both chosen and applied, so posture demotion covers it.
 * One the VPN control server call; called when the endpoint creates the row.
 */
function sec_trust_adopt(PDO $db, int $id): void {
    if (!sec_trust_migrated($db)) return;
    $dev = sec_dev_get($db, $id);
    if (!$dev || !empty($dev['trust']) || !empty($dev['trust_applied']) || (string)($dev['vpn_node'] ?? '') === '') return;
    $hs = sec_trust_node(sec_cfg(), (string)$dev['vpn_node'], $answered, (int)($dev['vpn_node_id'] ?? 0));
    // the VPN control server didn't answer: mark it so the endpoint tries again next check-in.
    $db->prepare('UPDATE sec_fleet_devices SET trust_note = ? WHERE id = ?')->execute([$answered ? null : SEC_TRUST_ADOPT_PENDING, $id]);
    foreach (($hs['tags'] ?? []) as $t) {
        $tier = substr((string)$t, 4);
        if (!in_array($tier, SEC_TRUST_TIERS, true)) continue;
        $db->prepare('UPDATE sec_fleet_devices SET trust = ?, trust_applied = ?, trust_applied_at = NOW() WHERE id = ? AND trust IS NULL')->execute([$tier, $tier, $id]);
        sec_dev_audit($db, $id, 'trust_adopted', 'node joined carrying tag:' . $tier);
        return;
    }
}

/** Set the chosen tier (null = untiered) and apply it. */
function sec_trust_set(PDO $db, int $id, ?string $tier): array {
    if ($tier !== null && !in_array($tier, SEC_TRUST_TIERS, true)) return ['ok' => false, 'err' => 'bad tier'];
    if (!sec_trust_migrated($db)) return ['ok' => false, 'err' => 'database schema is out of date (reload hub/schema/schema.sql)'];
    $dev = sec_dev_get($db, $id);
    if ($tier === null) {
        // A node that joined with an invite's pre-tagged key carries its tier tag even if the
        // hub never applied one, so ask the VPN control server rather than trusting trust_applied alone.
        $carried = $dev['trust_applied'] ?? null;
        if (empty($carried) && (string)($dev['vpn_node'] ?? '') !== '') {
            $hs = sec_trust_node(sec_cfg(), (string)$dev['vpn_node'], $answered, (int)($dev['vpn_node_id'] ?? 0));
            if (!$answered) return ['ok' => false, 'err' => "couldn't confirm this node's tags with the VPN control server — try again, or check the hub's the VPN control server API key"];
            foreach (($hs['tags'] ?? []) as $t) {
                if (in_array(substr((string)$t, 4), SEC_TRUST_TIERS, true)) { $carried = substr((string)$t, 4); break; }
            }
        }
        if (!empty($carried)) {
            return ['ok' => false, 'err' => 'this node already carries tag:' . $carried . ' — pick another tier, or re-join it to the VPN to go back to untiered'];
        }
    }
    $db->prepare('UPDATE sec_fleet_devices SET trust = ? WHERE id = ?')->execute([$tier, $id]);
    sec_dev_audit($db, $id, 'trust_set', $tier ?? 'untiered');
    return sec_trust_sync($db, $id, true);
}

/**
 * Extra pre-auth key fields for an invite or device tier: the key is pre-tagged with the
 * tier, so the node has the right access from its first connection (phones never check in,
 * so nothing would apply it later). Guest keys are also ephemeral.
 */
function sec_trust_preauth_extra(?string $tier): array {
    if ($tier === null || !in_array($tier, SEC_TRUST_TIERS, true)) return [];
    $x = ['aclTags' => ['tag:' . $tier]];
    if ($tier === 'guest') $x['ephemeral'] = true;
    return $x;
}
