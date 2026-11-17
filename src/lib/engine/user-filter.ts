import type { DiscoveredDomain, PanelType } from '@/types';

export interface SelectableBackupAccount {
  /** Khóa lưu trong excluded_users_json khi bỏ chọn (systemUser hoặc main domain trên aaPanel) */
  key: string;
  label: string;
  systemUser: string;
  domains: DiscoveredDomain[];
  databasesCount: number;
}

export function parseExcludedUsersJson(raw?: string | null): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return Array.from(
      new Set(
        parsed
          .map((item) => String(item || '').trim())
          .filter((item) => item.length > 0 && item.length <= 128)
      )
    );
  } catch {
    return [];
  }
}

export function parseDiscoveredDomainsCacheJson(
  raw?: string | null
): DiscoveredDomain[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (d) =>
        d &&
        typeof d === 'object' &&
        typeof d.domain === 'string' &&
        typeof d.systemUser === 'string'
    ) as DiscoveredDomain[];
  } catch {
    return [];
  }
}

/**
 * Gom danh sách domain phát hiện được trên VPS thành các tài khoản User có thể tick chọn/bỏ chọn.
 * - Trên DirectAdmin, cPanel, Plesk, HestiaCP, CloudPanel: gom theo từng `systemUser`.
 * - Trên aaPanel (nơi tất cả website dùng chung user hệ thống `www`): gom theo từng Website chính (`parentDomain || domain`).
 */
export function groupDomainsIntoSelectableAccounts(
  domains: DiscoveredDomain[],
  panelType?: PanelType
): SelectableBackupAccount[] {
  if (!domains || domains.length === 0) return [];

  const distinctSysUsers = new Set(
    domains.map((d) => (d.systemUser || '').trim().toLowerCase()).filter(Boolean)
  );
  const useDomainAsAccountKey =
    panelType === 'AAPANEL' ||
    (distinctSysUsers.size === 1 &&
      (distinctSysUsers.has('www') || distinctSysUsers.has('nobody')) &&
      domains.length > 1);

  const map = new Map<string, SelectableBackupAccount>();

  for (const dom of domains) {
    const rawKey = useDomainAsAccountKey
      ? (dom.parentDomain || dom.domain || '').trim()
      : (dom.systemUser || dom.domain || '').trim();
    if (!rawKey) continue;
    const normKey = rawKey.toLowerCase();

    let acc = map.get(normKey);
    if (!acc) {
      acc = {
        key: rawKey,
        label: rawKey,
        systemUser: dom.systemUser || 'www',
        domains: [],
        databasesCount: 0,
      };
      map.set(normKey, acc);
    }
    acc.domains.push(dom);
    acc.databasesCount += Array.isArray(dom.databases) ? dom.databases.length : 0;
  }

  return Array.from(map.values()).sort((a, b) =>
    a.label.localeCompare(b.label)
  );
}

/**
 * Kiểm tra một domain có nằm trong danh sách User/Account đã bị bỏ chọn (unticked) hay không.
 */
export function isDomainExcludedByUserFilter(
  dom: { domain: string; systemUser: string; parentDomain?: string },
  excludedList: string[]
): boolean {
  if (!excludedList || excludedList.length === 0) return false;
  const set = new Set(
    excludedList
      .map((u) => String(u || '').trim().toLowerCase())
      .filter(Boolean)
  );
  if (set.size === 0) return false;

  const sysUser = (dom.systemUser || '').trim().toLowerCase();
  const domainName = (dom.domain || '').trim().toLowerCase();
  const parentDom = (dom.parentDomain || '').trim().toLowerCase();

  return (
    (Boolean(sysUser) && set.has(sysUser)) ||
    (Boolean(domainName) && set.has(domainName)) ||
    (Boolean(parentDom) && set.has(parentDom))
  );
}

export function filterDomainsByExcludedUsers<
  T extends { domain: string; systemUser: string; parentDomain?: string }
>(
  domains: T[],
  excludedList: string[]
): {
  included: T[];
  skipped: T[];
} {
  if (!excludedList || excludedList.length === 0) {
    return { included: domains, skipped: [] };
  }
  const included: T[] = [];
  const skipped: T[] = [];
  for (const d of domains) {
    if (isDomainExcludedByUserFilter(d, excludedList)) {
      skipped.push(d);
    } else {
      included.push(d);
    }
  }
  return { included, skipped };
}
