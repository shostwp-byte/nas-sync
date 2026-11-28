import { execRemoteSSH, shellSingleQuote } from '@/lib/ssh';
import type {
  DiscoveredDomain,
  MysqlAdminCredentials,
  ServerRecord,
} from '@/types';
import {
  assertSafe,
  isSafeDomain,
  isSafeSystemUser,
} from '../safe-names';
import {
  buildPinnedCurrentDirPermissionCommand,
  finalizeDiscoveredDomains,
  type PanelAdapter,
} from './base';

/**
 * Adapter tích hợp SPanel (Ubuntu 24.04 LTS — FastAPI + SQLite /opt/spanel/backend/spanel.db + Nginx + Multi-PHP-FPM + MariaDB)
 * Tài liệu tham chiếu: https://github.com/shostwp-byte/spanel
 */
export class SPanelAdapter implements PanelAdapter {
  readonly panelType = 'SPANEL' as const;

  async getMysqlAdminCredentials(
    server: ServerRecord
  ): Promise<MysqlAdminCredentials> {
    const script = `
      if [ -f /root/.my.cnf ] && mysql --defaults-extra-file=/root/.my.cnf -e "SELECT 1" >/dev/null 2>&1; then
        echo "MODE_ROOT_CNF"
      elif [ -f /opt/spanel/.my.cnf ] && mysql --defaults-extra-file=/opt/spanel/.my.cnf -e "SELECT 1" >/dev/null 2>&1; then
        echo "MODE_SPANEL_CNF"
      elif [ -f /etc/mysql/debian.cnf ] && mysql --defaults-extra-file=/etc/mysql/debian.cnf -e "SELECT 1" >/dev/null 2>&1; then
        echo "MODE_DEBIAN_CNF"
      elif mysql -u root -e "SELECT 1" >/dev/null 2>&1; then
        echo "MODE_SOCKET_ROOT"
      else
        echo "ERR_NO_MYSQL_AUTH"
        exit 1
      fi
    `;
    const res = await execRemoteSSH(server, script, { zeroImpact: true });
    if (res.code !== 0 || res.stdout.includes('ERR_NO_MYSQL_AUTH')) {
      throw new Error(
        `Không thể xác thực MySQL/MariaDB Admin trên SPanel ${server.hostname}: ${res.stderr}`
      );
    }

    const mode = res.stdout.trim().split(/\r?\n/)[0];
    if (mode === 'MODE_ROOT_CNF') {
      return { user: 'root', defaultsFile: '/root/.my.cnf' };
    }
    if (mode === 'MODE_SPANEL_CNF') {
      return { user: 'spanel', defaultsFile: '/opt/spanel/.my.cnf' };
    }
    if (mode === 'MODE_DEBIAN_CNF') {
      return { user: 'debian-sys-maint', defaultsFile: '/etc/mysql/debian.cnf' };
    }
    return { user: 'root' };
  }

  async discoverDomains(server: ServerRecord): Promise<DiscoveredDomain[]> {
    const pyScript = `
import json, os, re, sqlite3

def resolve_spanel_db_path():
    env_file = '/opt/spanel/backend/.env'
    if os.path.isfile(env_file):
        try:
            with open(env_file, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#') or '=' not in line:
                        continue
                    k, v = line.split('=', 1)
                    if k.strip().upper() == 'DATABASE_URL':
                        val = v.strip().strip('"').strip("'")
                        if val.startswith('sqlite:///'):
                            raw_p = val[len('sqlite:///'):]
                            if raw_p.startswith('./'):
                                cand = os.path.normpath(os.path.join('/opt/spanel/backend', raw_p))
                            elif not raw_p.startswith('/'):
                                cand = os.path.normpath(os.path.join('/opt/spanel/backend', raw_p))
                            else:
                                cand = raw_p
                            if os.path.isfile(cand):
                                return cand
        except Exception:
            pass
    for cand in ('/opt/spanel/backend/spanel.db', '/opt/spanel/spanel.db', '/var/lib/spanel/spanel.db'):
        if os.path.isfile(cand):
            return cand
    return None

db_path = resolve_spanel_db_path()
if not db_path:
    raise SystemExit('ERR_NO_SPANEL_DB')

conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row
cur = conn.cursor()

tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
if 'websites' not in tables:
    print('[]')
    raise SystemExit(0)

def col_names(tbl):
    if tbl not in tables:
        return set()
    return {r[1] for r in cur.execute(f"PRAGMA table_info({tbl})").fetchall()}

users_map = {}
if 'users' in tables:
    for ur in cur.execute("SELECT id, username FROM users").fetchall():
        users_map[ur['id']] = (ur['username'] or '').strip()

wcols = col_names('websites')
sel_w = ['id', 'domain']
for opt_c in ('owner_id', 'root_path', 'document_root', 'linux_user', 'php_version', 'app_type'):
    if opt_c in wcols:
        sel_w.append(opt_c)

websites = [dict(r) for r in cur.execute(f"SELECT {', '.join(sel_w)} FROM websites ORDER BY id ASC").fetchall()]

db_accounts = []
if 'database_accounts' in tables:
    dcols = col_names('database_accounts')
    sel_d = ['id', 'db_name', 'db_user']
    for opt_c in ('owner_id', 'website_id'):
        if opt_c in dcols:
            sel_d.append(opt_c)
    if 'db_name' in dcols:
        db_accounts = [dict(r) for r in cur.execute(f"SELECT {', '.join(sel_d)} FROM database_accounts ORDER BY id ASC").fetchall()]

def read_cfg_blob(paths):
    chunks = []
    for base in paths:
        if not base or not os.path.isdir(base):
            continue
        for rel in ('wp-config.php', '.env', 'configuration.php', 'config.php'):
            fp = os.path.join(base, rel)
            try:
                if os.path.isfile(fp) and not os.path.islink(fp) and os.path.getsize(fp) <= 262144:
                    with open(fp, 'r', encoding='utf-8', errors='ignore') as f:
                        chunks.append(f.read(16384))
            except Exception:
                pass
    return '\\n'.join(chunks)

all_doms = [(w.get('domain') or '').strip().lower() for w in websites if w.get('domain')]
out = []
assigned_dbs = set()
site_meta = []

for w in websites:
    dom = (w.get('domain') or '').strip()
    if not dom:
        continue
    owner_user = users_map.get(w.get('owner_id'), '')
    linux_user = (w.get('linux_user') or '').strip()
    rpath = (w.get('root_path') or '').strip().rstrip('/')

    # Ưu tiên linux_user thực tế sở hữu thư mục trên hệ thống tệp (/home/<user>/<domain>)
    suser = linux_user or owner_user
    if not suser and rpath.startswith('/home/'):
        parts = [p for p in rpath.split('/') if p]
        if len(parts) >= 2:
            suser = parts[1]
    if not suser:
        suser = 'spanel'

    if not rpath:
        rpath = f'/home/{suser}/{dom}'

    droot = (w.get('document_root') or 'public_html').strip().strip('/')
    if droot and droot != '.' and not rpath.endswith('/' + droot):
        cand_webroot = rpath + '/' + droot
        webroot = cand_webroot if (os.path.isdir(cand_webroot) or not os.path.isdir(rpath)) else rpath
    else:
        webroot = rpath

    php_ver = (w.get('php_version') or '').strip()
    app_type = (w.get('app_type') or '').strip().lower()
    if app_type == 'application' and not php_ver:
        php_label = 'SPanel Node/App'
    elif php_ver:
        php_label = f'SPanel PHP {php_ver}'
    else:
        php_label = 'SPanel PHP 8.4'

    parent_dom = None
    dlow = dom.lower()
    for cand in all_doms:
        if cand != dlow and dlow.endswith('.' + cand):
            if parent_dom is None or len(cand) > len(parent_dom):
                parent_dom = cand

    site_dbs = []
    for d in db_accounts:
        dbn = (d.get('db_name') or '').strip()
        if not dbn:
            continue
        if d.get('website_id') == w.get('id'):
            site_dbs.append({
                'name': dbn,
                'user': (d.get('db_user') or '').strip() or suser,
                'engine': 'MYSQL'
            })
            assigned_dbs.add(dbn)

    item = {
        'domain': dom,
        'systemUser': suser,
        'webroot': webroot,
        'phpVersion': php_label,
        'isSubdomain': bool(parent_dom),
        'parentDomain': parent_dom,
        'databases': site_dbs
    }
    out.append(item)
    site_meta.append((item, w.get('owner_id'), rpath, webroot))

# Khớp các DB chưa gán website_id bằng cách đọc wp-config.php / .env trong webroot hoặc root_path
for item, owner_id, rpath, webroot in site_meta:
    blob = read_cfg_blob([webroot, rpath])
    if not blob:
        continue
    for d in db_accounts:
        dbn = (d.get('db_name') or '').strip()
        if not dbn or dbn in assigned_dbs:
            continue
        pat = '(?:DB_NAME|DB_DATABASE|[$]db|dbname|database)[^;\\n]*[\\x27"=\\t ]' + re.escape(dbn) + '(?:[\\x27"\\t \\r;]|$)'
        if re.search(pat, blob, re.I):
            item['databases'].append({
                'name': dbn,
                'user': (d.get('db_user') or '').strip() or item['systemUser'],
                'engine': 'MYSQL'
            })
            assigned_dbs.add(dbn)

# Nếu vẫn còn DB chưa gán website_id, gom về website đầu tiên cùng owner_id (hoặc website đầu tiên)
for d in db_accounts:
    dbn = (d.get('db_name') or '').strip()
    if not dbn or dbn in assigned_dbs:
        continue
    target_item = None
    d_owner = d.get('owner_id')
    if d_owner is not None:
        for item, owner_id, _rp, _wr in site_meta:
            if owner_id == d_owner:
                target_item = item
                break
    if target_item is None and out:
        target_item = out[0]
    if target_item is not None:
        target_item['databases'].append({
            'name': dbn,
            'user': (d.get('db_user') or '').strip() or target_item['systemUser'],
            'engine': 'MYSQL'
        })
        assigned_dbs.add(dbn)

print(json.dumps(out))
`;

    const cmd = `
      PY="/opt/spanel/backend/.venv/bin/python3"
      [ ! -x "$PY" ] && PY="/opt/spanel/venv/bin/python3"
      [ ! -x "$PY" ] && PY="python3"
      "$PY" -c ${shellSingleQuote(pyScript)}
    `;
    const res = await execRemoteSSH(server, cmd, {
      zeroImpact: true,
      timeoutMs: 60000,
    });
    if (res.code !== 0) {
      throw new Error(
        `Lỗi đọc SQLite spanel.db trên SPanel ${server.hostname}: ${res.stderr}`
      );
    }

    const parsed = JSON.parse(res.stdout.trim() || '[]') as DiscoveredDomain[];
    return finalizeDiscoveredDomains(parsed);
  }

  async resolveTargetWebroot(
    server: ServerRecord,
    systemUser: string,
    domain: string
  ): Promise<string> {
    assertSafe(isSafeSystemUser, systemUser, 'systemUser');
    assertSafe(isSafeDomain, domain, 'domain');

    if (!server.is_mock) {
      const pyScript = `
import os, sqlite3
for db_path in ('/opt/spanel/backend/spanel.db', '/opt/spanel/spanel.db', '/var/lib/spanel/spanel.db'):
    if os.path.isfile(db_path):
        try:
            conn = sqlite3.connect(db_path)
            cur = conn.cursor()
            cols = {r[1] for r in cur.execute("PRAGMA table_info(websites)").fetchall()}
            if 'domain' in cols and 'root_path' in cols:
                droot_col = 'document_root' if 'document_root' in cols else None
                if droot_col:
                    row = cur.execute(f"SELECT root_path, {droot_col} FROM websites WHERE LOWER(domain) = LOWER(?) LIMIT 1", (${JSON.stringify(
                      domain
                    )},)).fetchone()
                else:
                    row = cur.execute("SELECT root_path, 'public_html' FROM websites WHERE LOWER(domain) = LOWER(?) LIMIT 1", (${JSON.stringify(
                      domain
                    )},)).fetchone()
                if row and row[0]:
                    rpath = str(row[0]).strip().rstrip('/')
                    droot = str(row[1] or 'public_html').strip().strip('/')
                    if droot and droot != '.' and not rpath.endswith('/' + droot):
                        print(rpath + '/' + droot)
                    else:
                        print(rpath)
                    raise SystemExit(0)
        except SystemExit:
            raise
        except Exception:
            pass
`;
      const cmd = `
        PY="/opt/spanel/backend/.venv/bin/python3"
        [ ! -x "$PY" ] && PY="/opt/spanel/venv/bin/python3"
        [ ! -x "$PY" ] && PY="python3"
        OUT=$("$PY" -c ${shellSingleQuote(pyScript)} 2>/dev/null || true)
        if [ -n "$OUT" ]; then echo "$OUT"; exit 0; fi
        SYS_USER=${shellSingleQuote(systemUser)}
        DOM=${shellSingleQuote(domain)}
        USER_HOME=$(getent passwd "$SYS_USER" 2>/dev/null | cut -d: -f6 || true)
        [ -z "$USER_HOME" ] && USER_HOME="/home/$SYS_USER"
        echo "$USER_HOME/$DOM/public_html"
      `;
      const res = await execRemoteSSH(server, cmd, { zeroImpact: true });
      if (res.code === 0 && res.stdout.trim()) {
        return res.stdout.trim().split('\n')[0].trim();
      }
    }
    return `/home/${systemUser}/${domain}/public_html`;
  }

  buildPermissionFixCommand(
    systemUser: string,
    _domain: string,
    targetWebroot: string
  ): string {
    assertSafe(isSafeSystemUser, systemUser, 'systemUser');
    return buildPinnedCurrentDirPermissionCommand(
      targetWebroot,
      `chown -hR ${shellSingleQuote(`${systemUser}:${systemUser}`)} .`
    );
  }
}
