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

export class DirectAdminAdapter implements PanelAdapter {
  readonly panelType = 'DIRECTADMIN' as const;

  async getMysqlAdminCredentials(
    server: ServerRecord
  ): Promise<MysqlAdminCredentials> {
    // S11 Security Fix: Chỉ lấy username từ mysql.conf (hoặc fallback /root/.my.cnf), mật khẩu được đọc cục bộ trên VPS qua remoteAuthPrelude
    const script = `
      CONF="/usr/local/directadmin/conf/mysql.conf"
      if [ -f "$CONF" ]; then
        U=$(grep -E '^user=' "$CONF" | head -n1 | cut -d= -f2- | tr -d '\\r\\n ')
        printf "OK|%s\\n" "\${U:-da_admin}"
      elif [ -f /root/.my.cnf ]; then
        U=$(grep -E '^user[[:space:]]*=' /root/.my.cnf | head -n1 | cut -d= -f2- | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//")
        printf "MYCNF|%s\\n" "\${U:-root}"
      else
        echo "ERR_NO_CONF"
        exit 1
      fi
    `;
    const res = await execRemoteSSH(server, script, { zeroImpact: true });
    const firstLine = res.stdout.split(/\r?\n/)[0] || '';
    if (res.code === 0 && firstLine.startsWith('MYCNF|')) {
      const user = firstLine.slice('MYCNF|'.length).trim() || 'root';
      return {
        user,
        defaultsFile: '/root/.my.cnf',
      };
    }
    if (res.code !== 0 || !firstLine.startsWith('OK|')) {
      throw new Error(
        `Không đọc được /usr/local/directadmin/conf/mysql.conf trên ${server.hostname}: ${res.stderr}`
      );
    }
    const user = firstLine.slice(3).trim();
    return {
      user: user || 'da_admin',
      remoteAuthPrelude:
        'export MYSQL_PWD="$(grep -E \'^passwd=\' /usr/local/directadmin/conf/mysql.conf | head -n1 | cut -d= -f2- | tr -d \'\\r\\n\')"; DA_SOCK="$(grep -E \'^socket=\' /usr/local/directadmin/conf/mysql.conf | head -n1 | cut -d= -f2- | tr -d \'\\r\\n \')"; [ -n "$DA_SOCK" ] && [ -S "$DA_SOCK" ] && export MYSQL_UNIX_PORT="$DA_SOCK" || true',
    };
  }

  async discoverDomains(server: ServerRecord): Promise<DiscoveredDomain[]> {
    const pgListCmd = shellSingleQuote(
      `psql -Atc ${shellSingleQuote(
        "SELECT datname FROM pg_database WHERE datistemplate = false AND datname <> 'postgres'"
      )}`
    );

    const script = `
      DA_MYSQL_CONF="/usr/local/directadmin/conf/mysql.conf"
      if [ ! -f "$DA_MYSQL_CONF" ] && [ ! -d /usr/local/directadmin/data/users ]; then
        echo "Không đọc được /usr/local/directadmin/conf/mysql.conf" >&2
        exit 1
      fi
      DA_MYSQL_USER=$(grep -E '^user=' "$DA_MYSQL_CONF" 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '\\r\\n ')
      [ -z "$DA_MYSQL_USER" ] && DA_MYSQL_USER="da_admin"
      DA_MYSQL_PWD=$(grep -E '^passwd=' "$DA_MYSQL_CONF" 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '\\r\\n')
      ALL_DBS=$(MYSQL_PWD="$DA_MYSQL_PWD" mysql -u "$DA_MYSQL_USER" -N -B -e "SHOW DATABASES;" 2>/dev/null | grep -Ev '^(information_schema|performance_schema|mysql|sys)$' || true)
      ALL_DBS_CSV=$(printf "%s\\n" "$ALL_DBS" | paste -sd "," - || true)
      unset DA_MYSQL_PWD
      ALL_PG_DBS=$(command -v psql >/dev/null 2>&1 && su - postgres -c ${pgListCmd} 2>/dev/null || true)
      DA_SUB_IN_DOMAINS=$(grep -E '^(create_subdomain_docroot_in_domains_dir|subdomain_docroot_in_domains_dir)=1' /usr/local/directadmin/conf/directadmin.conf 2>/dev/null | head -n1 || true)

      detect_dbs_in_webroot() {
        wroot="$1"
        udbs="$2"
        [ ! -d "$wroot" ] && return 0
        cfg_blob=""
        for cf in "$wroot/wp-config.php" "$wroot/.env" "$wroot/configuration.php" "$wroot/config.php" "$wroot/src/config.php"; do
          if [ -f "$cf" ] && [ ! -L "$cf" ]; then
            cfg_blob="$cfg_blob
$(head -n 120 "$cf" 2>/dev/null || true)"
          fi
        done
        [ -z "$cfg_blob" ] && return 0
        matched=""
        OLD_IFS="$IFS"
        IFS=","
        for dbn in $udbs; do
          [ -z "$dbn" ] && continue
          if printf "%s" "$cfg_blob" | grep -Fq "$dbn"; then
            if [ -z "$matched" ]; then matched="$dbn"; else matched="$matched,$dbn"; fi
          fi
        done
        if [ -z "$matched" ] && [ -n "$ALL_DBS_CSV" ]; then
          for dbn in $ALL_DBS_CSV; do
            [ -z "$dbn" ] && continue
            if printf "%s" "$cfg_blob" | grep -Eq "(DB_NAME|DB_DATABASE|[$]db|dbname|database)[^;\\n]*['\\"=[:space:]]\${dbn}(['\\"[:space:]\\r;]|$)"; then
              if [ -z "$matched" ]; then matched="$dbn"; else matched="$matched,$dbn"; fi
            fi
          done
        fi
        IFS="$OLD_IFS"
        printf "%s" "$matched"
      }

      for dlist in /usr/local/directadmin/data/users/*/domains.list; do
        [ -f "$dlist" ] || continue
        user_dir=$(dirname "$dlist")
        sys_user=$(basename "$user_dir")
        user_dbs=$(printf "%s\\n" "$ALL_DBS" | grep -E "^\${sys_user}_" | paste -sd "," - || true)
        user_pg_dbs=$(printf "%s\\n" "$ALL_PG_DBS" | grep -E "^\${sys_user}_" | paste -sd "," - || true)
        printf "USERDBS|%s|%s\\n" "$sys_user" "$user_dbs"
        [ -n "$user_pg_dbs" ] && printf "USERPGDBS|%s|%s\\n" "$sys_user" "$user_pg_dbs"

        while IFS= read -r dom || [ -n "$dom" ]; do
          dom=$(printf "%s" "$dom" | tr -d '\\r\\n ')
          [ -z "$dom" ] && continue
          webroot="/home/$sys_user/domains/$dom/public_html"
          php_ver="8.1"
          conf_file="$user_dir/domains/$dom.conf"
          if [ -f "$conf_file" ]; then
            custom_doc=$(grep -E '^document_root=' "$conf_file" | head -n1 | cut -d= -f2- | tr -d '\\r\\n')
            if [ -n "$custom_doc" ]; then
              case "$custom_doc" in
                /home/*) webroot="$custom_doc" ;;
                /*) webroot="/home/$sys_user$custom_doc" ;;
                *) webroot="/home/$sys_user/$custom_doc" ;;
              esac
            fi
            pver=$(grep -E '^php1_select=' "$conf_file" | head -n1 | cut -d= -f2- | tr -d '\\r\\n')
            [ -n "$pver" ] && php_ver="PHP-Select-$pver"
          fi

          dom_dbs=$(detect_dbs_in_webroot "$webroot" "$user_dbs")
          printf "ROW|%s|%s|%s|%s|0||%s\\n" "$dom" "$sys_user" "$webroot" "$php_ver" "$dom_dbs"

          # Quét đầy đủ Subdomains của user trong <domain>.subdomains
          sub_list_file="$user_dir/domains/$dom.subdomains"
          ov_file="$user_dir/domains/$dom.subdomains.docroot.override"
          if [ -f "$sub_list_file" ]; then
            while IFS= read -r sub || [ -n "$sub" ]; do
              sub=$(printf "%s" "$sub" | tr -d '\\r\\n ')
              [ -z "$sub" ] && continue
              full_sub="\${sub}.\${dom}"
              sub_webroot=""
              sub_php="$php_ver"

              if [ -f "$ov_file" ]; then
                ov_line=$(grep -E "^\${sub}=" "$ov_file" 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '\\r\\n' || true)
                if [ -n "$ov_line" ]; then
                  pub_raw=$(printf "%s" "$ov_line" | tr '&' '\\n' | grep -E '^public_html=' | head -n1 | cut -d= -f2- || true)
                  p1_raw=$(printf "%s" "$ov_line" | tr '&' '\\n' | grep -E '^php1_select=' | head -n1 | cut -d= -f2- || true)
                  if [ -n "$pub_raw" ]; then
                    decoded=$(/usr/bin/printf '%b' "$(printf '%s' "$pub_raw" | sed 's/+/ /g; s/%/\\\\x/g')" 2>/dev/null || printf '%s' "$pub_raw" | sed 's/%2F/\\//gi; s/%20/ /g')
                    case "$decoded" in
                      /home/*) sub_webroot="$decoded" ;;
                      /*) sub_webroot="/home/$sys_user$decoded" ;;
                      *) sub_webroot="/home/$sys_user/$decoded" ;;
                    esac
                  fi
                  [ -n "$p1_raw" ] && sub_php="PHP-Select-$p1_raw"
                fi
              fi

              if [ -z "$sub_webroot" ]; then
                cand_modern="/home/$sys_user/domains/$full_sub/public_html"
                cand_legacy="/home/$sys_user/domains/$dom/public_html/$sub"
                if [ -d "$cand_modern" ] && [ ! -d "$cand_legacy" ]; then
                  sub_webroot="$cand_modern"
                elif [ -d "$cand_legacy" ] && [ ! -d "$cand_modern" ]; then
                  sub_webroot="$cand_legacy"
                elif grep -Fq "$cand_modern" "$user_dir/httpd.conf" "$user_dir/nginx.conf" "$user_dir/openlitespeed.conf" 2>/dev/null; then
                  sub_webroot="$cand_modern"
                elif [ -d "$cand_modern" ] || [ -n "$DA_SUB_IN_DOMAINS" ]; then
                  sub_webroot="$cand_modern"
                else
                  sub_webroot="$cand_legacy"
                fi
              fi

              sub_dbs=$(detect_dbs_in_webroot "$sub_webroot" "$user_dbs")
              printf "ROW|%s|%s|%s|%s|1|%s|%s\\n" "$full_sub" "$sys_user" "$sub_webroot" "$sub_php" "$dom" "$sub_dbs"
            done < "$sub_list_file"
          fi
        done < "$dlist"
      done
    `;

    const res = await execRemoteSSH(server, script, {
      zeroImpact: true,
      timeoutMs: 90000,
    });
    if (res.code !== 0) {
      throw new Error(
        `Lỗi quét danh sách domain/subdomain DirectAdmin trên ${server.hostname}: ${res.stderr}`
      );
    }

    const userAllDbs = new Map<string, string[]>();
    const userAllPgDbs = new Map<string, string[]>();
    const claimedUserDbs = new Map<string, Set<string>>();
    const rawOut: DiscoveredDomain[] = [];

    for (const line of res.stdout.split('\n')) {
      if (line.startsWith('USERPGDBS|')) {
        const [, sysUser, dbsCsv] = line.split('|');
        if (sysUser) {
          userAllPgDbs.set(
            sysUser.trim(),
            (dbsCsv || '')
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean)
          );
        }
        continue;
      }
      if (line.startsWith('USERDBS|')) {
        const [, sysUser, dbsCsv] = line.split('|');
        if (sysUser) {
          const list = (dbsCsv || '')
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean);
          userAllDbs.set(sysUser.trim(), list);
          claimedUserDbs.set(sysUser.trim(), new Set());
        }
        continue;
      }

      if (!line.startsWith('ROW|')) continue;
      const [, domain, systemUser, webroot, phpVersion, isSubFlag, parentDom, dbsCsv] =
        line.split('|');
      if (!domain || !systemUser) continue;

      const cleanUser = systemUser.trim();
      const claimed = claimedUserDbs.get(cleanUser) || new Set<string>();
      claimedUserDbs.set(cleanUser, claimed);

      const siteDbs: Array<{ name: string; user?: string }> = [];
      for (const rawDb of (dbsCsv || '').split(',')) {
        const dbName = rawDb.trim();
        if (dbName && !claimed.has(dbName)) {
          claimed.add(dbName);
          siteDbs.push({ name: dbName, user: cleanUser });
        }
      }

      rawOut.push({
        domain: domain.trim(),
        systemUser: cleanUser,
        webroot: webroot.trim(),
        phpVersion: (phpVersion || '8.1').trim(),
        isSubdomain: isSubFlag === '1',
        parentDomain: parentDom?.trim() || undefined,
        databases: siteDbs,
      });
    }

    // Đảm bảo mọi DB chưa khớp file cấu hình vẫn được gán vào domain đầu tiên của user (không bỏ sót bất kỳ DB nào)
    for (const [sysUser, allDbs] of userAllDbs.entries()) {
      const claimed = claimedUserDbs.get(sysUser) || new Set<string>();
      const unclaimed = allDbs.filter((d) => !claimed.has(d));
      if (unclaimed.length > 0) {
        const primaryDom =
          rawOut.find((d) => d.systemUser === sysUser && !d.isSubdomain) ||
          rawOut.find((d) => d.systemUser === sysUser);
        if (primaryDom) {
          for (const dbName of unclaimed) {
            primaryDom.databases.push({ name: dbName, user: sysUser, engine: 'MYSQL' });
          }
        }
      }
    }

    for (const [sysUser, pgDbs] of userAllPgDbs.entries()) {
      if (pgDbs.length > 0) {
        const primaryDom =
          rawOut.find((d) => d.systemUser === sysUser && !d.isSubdomain) ||
          rawOut.find((d) => d.systemUser === sysUser);
        if (primaryDom) {
          for (const pgName of pgDbs) {
            primaryDom.databases.push({
              name: pgName,
              user: sysUser,
              engine: 'POSTGRESQL',
            });
          }
        }
      }
    }

    return finalizeDiscoveredDomains(rawOut);
  }

  async resolveTargetWebroot(
    server: ServerRecord,
    systemUser: string,
    domain: string
  ): Promise<string> {
    assertSafe(isSafeSystemUser, systemUser, 'systemUser');
    assertSafe(isSafeDomain, domain, 'domain');

    if (!server.is_mock) {
      const checkCmd = `
        SYS_USER=${shellSingleQuote(systemUser)}
        DOM=${shellSingleQuote(domain)}
        USER_HOME=$(getent passwd "$SYS_USER" 2>/dev/null | cut -d: -f6 || true)
        [ -z "$USER_HOME" ] && USER_HOME="/home/$SYS_USER"
        USER_DIR="/usr/local/directadmin/data/users/$SYS_USER"
        CONF="$USER_DIR/domains/$DOM.conf"
        if [ -f "$CONF" ]; then
          DOC=$(grep -E '^document_root=' "$CONF" | head -n1 | cut -d= -f2- | tr -d '\\r\\n')
          if [ -n "$DOC" ]; then
            case "$DOC" in
              /home*/*) echo "$DOC"; exit 0 ;;
              /*) echo "$USER_HOME$DOC"; exit 0 ;;
              *) echo "$USER_HOME/$DOC"; exit 0 ;;
            esac
          fi
          echo "$USER_HOME/domains/$DOM/public_html"
          exit 0
        fi

        # Kiểm tra nếu domain là Subdomain của một domain cha thuộc user
        for subf in "$USER_DIR"/domains/*.subdomains; do
          [ -f "$subf" ] || continue
          pdom=$(basename "$subf" .subdomains)
          case "$DOM" in
            *."$pdom")
              sub_prefix="\${DOM%.$pdom}"
              ovf="$USER_DIR/domains/$pdom.subdomains.docroot.override"
              if [ -f "$ovf" ]; then
                ov_line=$(awk -F= -v k="$sub_prefix" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$ovf" 2>/dev/null | tr -d '\\r\\n' || true)
                pub_raw=$(printf "%s" "$ov_line" | tr '&' '\\n' | grep -E '^public_html=' | head -n1 | cut -d= -f2- || true)
                if [ -n "$pub_raw" ]; then
                  decoded=$(/usr/bin/printf '%b' "$(printf '%s' "$pub_raw" | sed 's/+/ /g; s/%/\\\\x/g')" 2>/dev/null || printf '%s' "$pub_raw" | sed 's/%2F/\\//gi; s/%20/ /g')
                  case "$decoded" in
                    /home*/*) echo "$decoded"; exit 0 ;;
                    /*) echo "$USER_HOME$decoded"; exit 0 ;;
                    *) echo "$USER_HOME/$decoded"; exit 0 ;;
                  esac
                fi
              fi
              if [ -d "$USER_HOME/domains/$DOM/public_html" ]; then
                echo "$USER_HOME/domains/$DOM/public_html"
                exit 0
              fi
              if [ -d "$USER_HOME/domains/$pdom/public_html/$sub_prefix" ]; then
                echo "$USER_HOME/domains/$pdom/public_html/$sub_prefix"
                exit 0
              fi
              ;;
          esac
        done

        echo "$USER_HOME/domains/$DOM/public_html"
      `;
      const res = await execRemoteSSH(server, checkCmd, { zeroImpact: true });
      if (res.code === 0 && res.stdout.trim()) {
        return res.stdout.trim().split('\n')[0].trim();
      }
    }
    return `/home/${systemUser}/domains/${domain}/public_html`;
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
