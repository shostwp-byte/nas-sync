'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  CheckCircle2,
  Copy,
  Edit3,
  FolderKanban,
  KeyRound,
  Play,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Users,
  X,
} from 'lucide-react';
import { useRealtime } from '@/components/SocketProvider';
import {
  groupDomainsIntoSelectableAccounts,
  isDomainExcludedByUserFilter,
  parseDiscoveredDomainsCacheJson,
  parseExcludedUsersJson,
} from '@/lib/engine/user-filter';
import { formatDateTime, getPanelBadgeClass } from '@/lib/format';
import type {
  DiscoveredDomain,
  PanelType,
  ServerGroupColor,
  ServerGroupRecord,
  ServerRecord,
  SSHKeyRecord,
  StorageVolume,
  UserRole,
} from '@/types';

interface ExtendedServer extends ServerRecord {
  snapshots_count?: number;
  last_backup_at?: string | null;
}

const GROUP_COLOR_CLASSES: Record<ServerGroupColor, string> = {
  blue: 'bg-blue-500/15 text-blue-300 border-blue-500/35',
  emerald: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
  amber: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  violet: 'bg-violet-500/15 text-violet-300 border-violet-500/35',
  cyan: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35',
  rose: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
};

const GROUP_COLOR_OPTIONS: Array<{ value: ServerGroupColor; label: string }> = [
  { value: 'blue', label: 'Xanh dương (Blue)' },
  { value: 'emerald', label: 'Xanh ngọc (Emerald)' },
  { value: 'cyan', label: 'Xanh lơ (Cyan)' },
  { value: 'violet', label: 'Tím (Violet)' },
  { value: 'amber', label: 'Vàng cam (Amber)' },
  { value: 'rose', label: 'Đỏ hồng (Rose)' },
];

const PANEL_OPTIONS: Array<{ value: PanelType; label: string }> = [
  { value: 'DIRECTADMIN', label: 'DirectAdmin' },
  { value: 'CPANEL', label: 'cPanel / WHM' },
  { value: 'PLESK', label: 'Plesk Obsidian' },
  { value: 'AAPANEL', label: 'aaPanel / BT Panel' },
  { value: 'CYBERPANEL', label: 'CyberPanel (OpenLiteSpeed)' },
  { value: 'HESTIACP', label: 'HestiaCP' },
  { value: 'CLOUDPANEL', label: 'CloudPanel' },
  { value: 'SPANEL', label: 'SPanel (Ubuntu 24.04)' },
];

const PANEL_LABELS: Record<PanelType, string> = {
  DIRECTADMIN: 'DirectAdmin',
  CPANEL: 'cPanel / WHM',
  PLESK: 'Plesk Obsidian',
  AAPANEL: 'aaPanel / BT Panel',
  CYBERPANEL: 'CyberPanel (OpenLiteSpeed)',
  HESTIACP: 'HestiaCP',
  CLOUDPANEL: 'CloudPanel',
  SPANEL: 'SPanel',
};

function formatTofuShort(fingerprint?: string): string {
  const raw = (fingerprint || '').trim();
  if (!raw) return 'SHA256:(Đã ghim)';
  const parenMatch = raw.match(/(\([^)]+\))$/);
  const algoSuffix = parenMatch ? ` ${parenMatch[1]}` : '';
  const hashPart = parenMatch ? raw.slice(0, parenMatch.index).trim() : raw;
  if (hashPart.length <= 24) {
    return `${hashPart}${algoSuffix}`;
  }
  return `${hashPart.slice(0, 19)}…${hashPart.slice(-4)}${algoSuffix}`;
}

export default function ServersPage() {
  const router = useRouter();
  const { lastUpdateCounter } = useRealtime();
  const [servers, setServers] = useState<ExtendedServer[]>([]);
  const [serverGroups, setServerGroups] = useState<ServerGroupRecord[]>([]);
  const [volumes, setVolumes] = useState<StorageVolume[]>([]);
  const [sshKeys, setSshKeys] = useState<SSHKeyRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [userRole, setUserRole] = useState<UserRole>('ADMIN');

  // Group Filter & Search State
  const [selectedGroupFilter, setSelectedGroupFilter] = useState<string>('ALL');
  const [serverSearchQuery, setServerSearchQuery] = useState('');

  // Server Group Management Modal State
  const [showGroupModal, setShowGroupModal] = useState(false);
  const [editingGroup, setEditingGroup] = useState<ServerGroupRecord | null>(
    null
  );
  const [groupFormName, setGroupFormName] = useState('');
  const [groupFormColor, setGroupFormColor] =
    useState<ServerGroupColor>('blue');
  const [groupFormDesc, setGroupFormDesc] = useState('');
  const [savingGroup, setSavingGroup] = useState(false);

  // Server Modal
  const [showServerModal, setShowServerModal] = useState(false);
  const [editingServer, setEditingServer] = useState<ExtendedServer | null>(null);
  const [form, setForm] = useState({
    hostname: '',
    ip_address: '',
    ssh_port: 22,
    ssh_user: 'root',
    ssh_key_path: '',
    panel_type: 'DIRECTADMIN' as PanelType,
    group_name: '',
    assigned_volume_id: '' as string | number,
    bw_limit_kbps: 25600,
    is_mock: false,
    notes: '',
    custom_excludes: '',
    backup_mailboxes: 0 as 0 | 1,
    backup_cronjobs: 0 as 0 | 1,
    backup_vhost_configs: 0 as 0 | 1,
  });

  // SSH Keys Modal
  const [showKeyModal, setShowKeyModal] = useState(false);
  const [keyName, setKeyName] = useState('nas_sync_ed25519');
  const [keyType, setKeyType] = useState<'ed25519' | 'rsa'>('ed25519');
  const [generatingKey, setGeneratingKey] = useState(false);
  const [copiedId, setCopiedId] = useState<number | null>(null);

  // Discovery Test & User Selection Modal
  const [testingServer, setTestingServer] = useState<ExtendedServer | null>(null);
  const [testLoading, setTestLoading] = useState(false);
  const [testResult, setTestResult] = useState<{
    ok: boolean;
    error?: string;
    ssh?: { osInfo?: string; uptime?: string; latencyMs: number };
    domains?: DiscoveredDomain[];
  } | null>(null);
  const [excludedUsersDraft, setExcludedUsersDraft] = useState<string[]>([]);
  const [userFilterSearch, setUserFilterSearch] = useState('');
  const [savingUserFilter, setSavingUserFilter] = useState(false);
  const [userFilterSavedMsg, setUserFilterSavedMsg] = useState<string | null>(
    null
  );

  // SSH Host Key TOFU Pinning State
  const [hostKeyBusyId, setHostKeyBusyId] = useState<number | null>(null);
  const [tofuFeedback, setTofuFeedback] = useState<{
    ok: boolean;
    text: string;
  } | null>(null);

  const loadData = useCallback(async () => {
    try {
      const [sRes, gRes, vRes, kRes] = await Promise.all([
        fetch('/api/servers'),
        fetch('/api/server-groups'),
        fetch('/api/volumes?refresh=0'),
        fetch('/api/ssh-keys'),
      ]);
      if (sRes.ok) setServers((await sRes.json()).servers || []);
      if (gRes.ok) setServerGroups((await gRes.json()).groups || []);
      if (vRes.ok) setVolumes((await vRes.json()).volumes || []);
      if (kRes.ok) setSshKeys((await kRes.json()).keys || []);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    fetch('/api/auth/me')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (active && data?.user?.role) {
          setUserRole(data.user.role as UserRole);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData, lastUpdateCounter]);

  const openAddServer = () => {
    setEditingServer(null);
    setForm({
      hostname: '',
      ip_address: '',
      ssh_port: 22,
      ssh_user: 'root',
      ssh_key_path: sshKeys[0]?.private_key_path || '',
      panel_type: 'DIRECTADMIN',
      group_name:
        selectedGroupFilter !== 'ALL' && selectedGroupFilter !== 'UNGROUPED'
          ? selectedGroupFilter
          : '',
      assigned_volume_id: volumes[0]?.id || '',
      bw_limit_kbps: 25600,
      is_mock: false,
      notes: '',
      custom_excludes: '',
      backup_mailboxes: 0,
      backup_cronjobs: 0,
      backup_vhost_configs: 0,
    });
    setShowServerModal(true);
  };

  const openEditServer = (srv: ExtendedServer) => {
    setEditingServer(srv);
    setForm({
      hostname: srv.hostname,
      ip_address: srv.ip_address,
      ssh_port: srv.ssh_port,
      ssh_user: srv.ssh_user,
      ssh_key_path: srv.ssh_key_path || '',
      panel_type: srv.panel_type,
      group_name: srv.group_name || '',
      assigned_volume_id: srv.assigned_volume_id || '',
      bw_limit_kbps: srv.bw_limit_kbps,
      is_mock: srv.is_mock === 1,
      notes: srv.notes || '',
      custom_excludes: srv.custom_excludes || '',
      backup_mailboxes: srv.backup_mailboxes ? 1 : 0,
      backup_cronjobs: srv.backup_cronjobs ? 1 : 0,
      backup_vhost_configs: srv.backup_vhost_configs ? 1 : 0,
    });
    setShowServerModal(true);
  };

  const saveServer = async (e: React.FormEvent) => {
    e.preventDefault();
    const url = editingServer
      ? `/api/servers/${editingServer.id}`
      : '/api/servers';
    const method = editingServer ? 'PATCH' : 'POST';

    const resp = await fetch(url, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...form,
        group_name: form.group_name.trim(),
        assigned_volume_id: form.assigned_volume_id
          ? Number(form.assigned_volume_id)
          : null,
        backup_mailboxes: form.backup_mailboxes ? 1 : 0,
        backup_cronjobs: form.backup_cronjobs ? 1 : 0,
        backup_vhost_configs: form.backup_vhost_configs ? 1 : 0,
      }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      alert(data.error || 'Lỗi lưu máy chủ');
      return;
    }
    setShowServerModal(false);
    await loadData();
  };

  const deleteServer = async (srv: ExtendedServer) => {
    if (
      !confirm(
        `Bạn có chắc muốn xóa máy chủ ${srv.hostname} khỏi danh sách quản trị?`
      )
    )
      return;
    await fetch(`/api/servers/${srv.id}`, { method: 'DELETE' });
    await loadData();
  };

  const handleTestDiscovery = async (
    srv: ExtendedServer,
    preferCacheFirst = false
  ) => {
    setTestingServer(srv);
    setUserFilterSearch('');
    setUserFilterSavedMsg(null);
    const currentExcluded = parseExcludedUsersJson(srv.excluded_users_json);
    setExcludedUsersDraft(currentExcluded);

    const cachedDomains = parseDiscoveredDomainsCacheJson(
      srv.discovered_users_cache_json
    );
    if (preferCacheFirst && cachedDomains.length > 0) {
      setTestLoading(false);
      setTestResult({
        ok: true,
        ssh: {
          osInfo: 'Bộ nhớ đệm đã quét gần nhất',
          uptime: 'Nhấn "Quét lại từ VPS" để làm mới',
          latencyMs: 0,
        },
        domains: cachedDomains,
      });
      return;
    }

    setTestLoading(true);
    setTestResult(null);
    try {
      const resp = await fetch(`/api/servers/${srv.id}/test`, {
        method: 'POST',
      });
      const json = await resp.json();
      setTestResult(json);
      if (Array.isArray(json.excluded_users)) {
        setExcludedUsersDraft(json.excluded_users);
      }
    } finally {
      setTestLoading(false);
      await loadData();
    }
  };

  const handleSaveUserFilter = async () => {
    if (!testingServer) return;
    setSavingUserFilter(true);
    setUserFilterSavedMsg(null);
    try {
      const resp = await fetch(`/api/servers/${testingServer.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          excluded_users: excludedUsersDraft,
        }),
      });
      const json = await resp.json();
      if (!resp.ok) {
        alert(json.error || 'Không thể lưu cấu hình lọc User sao lưu.');
        return;
      }
      setUserFilterSavedMsg(
        '✅ Đã lưu danh sách User sẽ sao lưu cho máy chủ này!'
      );
      await loadData();
    } finally {
      setSavingUserFilter(false);
    }
  };

  const handleSaveGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!groupFormName.trim()) return;
    setSavingGroup(true);
    try {
      const resp = await fetch('/api/server-groups', {
        method: editingGroup ? 'PATCH' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: editingGroup?.id,
          name: groupFormName.trim(),
          color: groupFormColor,
          description: groupFormDesc.trim(),
        }),
      });
      const json = await resp.json();
      if (!resp.ok) {
        alert(json.error || 'Không thể lưu nhóm máy chủ.');
        return;
      }
      if (
        editingGroup &&
        selectedGroupFilter === editingGroup.name &&
        editingGroup.name !== groupFormName.trim()
      ) {
        setSelectedGroupFilter(groupFormName.trim());
      }
      setEditingGroup(null);
      setGroupFormName('');
      setGroupFormColor('blue');
      setGroupFormDesc('');
      await loadData();
    } finally {
      setSavingGroup(false);
    }
  };

  const handleDeleteGroup = async (g: ServerGroupRecord) => {
    if (
      !confirm(
        `Xóa nhóm "${g.name}"? Các máy chủ trong nhóm sẽ được chuyển về "Chưa phân nhóm" (không xóa máy chủ).`
      )
    )
      return;
    const resp = await fetch(`/api/server-groups?id=${g.id}`, {
      method: 'DELETE',
    });
    if (resp.ok) {
      if (selectedGroupFilter === g.name) {
        setSelectedGroupFilter('ALL');
      }
      await loadData();
    }
  };

  const handleBatchBackupGroup = async (groupServers: ExtendedServer[]) => {
    const eligible = groupServers.filter(
      (s) => s.host_key_status !== 'MISMATCH' && s.status !== 'BACKUP_RUNNING'
    );
    if (eligible.length === 0) {
      alert('Không có máy chủ hợp lệ hoặc tất cả máy chủ trong nhóm đang chạy sao lưu.');
      return;
    }
    if (
      !confirm(
        `Kích hoạt sao lưu đồng loạt cho ${eligible.length} máy chủ trong nhóm hiện tại?`
      )
    )
      return;
    for (const srv of eligible) {
      await fetch('/api/jobs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ serverId: srv.id, verifyDb: true }),
      });
    }
    router.push('/jobs');
  };

  const handleStartBackup = async (srv: ExtendedServer) => {
    const resp = await fetch('/api/jobs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ serverId: srv.id, verifyDb: true }),
    });
    if (resp.ok) {
      router.push('/jobs');
    } else {
      const err = await resp.json();
      alert(err.error || 'Không thể tạo tiến trình sao lưu.');
    }
  };

  const handleGenerateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    setGeneratingKey(true);
    try {
      const resp = await fetch('/api/ssh-keys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'generate', name: keyName, keyType }),
      });
      const json = await resp.json();
      if (!resp.ok) {
        alert(json.error || 'Không thể sinh khóa SSH.');
        return;
      }
      setSshKeys(json.keys || []);
      setKeyName(`nas_sync_${Date.now().toString().slice(-4)}`);
    } finally {
      setGeneratingKey(false);
    }
  };

  const copyCommand = async (key: SSHKeyRecord) => {
    const safePub = key.public_key.trim().replace(/'/g, "'\\''");
    const cmd = `mkdir -p ~/.ssh && chmod 700 ~/.ssh && printf '%s\\n' '${safePub}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && (restorecon -Rv ~/.ssh 2>/dev/null || true)`;
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(cmd);
    } else {
      const ta = document.createElement('textarea');
      ta.value = cmd;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    setCopiedId(key.id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleHostKeyAction = async (
    srv: ExtendedServer,
    action: 'approve_new' | 'reset_tofu'
  ) => {
    const promptText =
      action === 'approve_new'
        ? [
            `🚨 CẢNH BÁO BẢO MẬT SSH TOFU — ${srv.hostname} (${srv.ip_address})`,
            '',
            `• Khóa cũ đang ghim: ${srv.host_key_fingerprint || '(Chưa rõ)'}`,
            `• Khóa mới phát hiện: ${
              srv.host_key_pending_fingerprint ||
              '(Sẽ quét trực tiếp từ máy chủ VPS)'
            }`,
            '',
            '⚠️ CHỈ XÁC NHẬN nếu bạn vừa chủ động cài đặt lại hệ điều hành (Reinstall OS), di chuyển VPS hoặc làm mới SSH Host Key trên máy chủ này. Nếu không, kết nối có thể đang bị tấn công giả mạo Man-in-the-Middle (MITM)!',
            '',
            'Bạn có chắc chắn muốn phê duyệt và ghim Host Key mới này không?',
          ].join('\n')
        : `Quét lại & đặt lại khóa định danh SSH TOFU cho máy chủ "${srv.hostname}" (${srv.ip_address})?\nHệ thống sẽ thu thập lại dấu vân tay SSH hiện tại của VPS để ghim bảo vệ.`;

    if (!confirm(promptText)) {
      return;
    }

    setHostKeyBusyId(srv.id);
    setTofuFeedback(null);
    try {
      const resp = await fetch(`/api/servers/${srv.id}/host-key`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action }),
      });
      const json = await resp.json().catch(() => ({}));
      if (!resp.ok || !json.ok) {
        setTofuFeedback({
          ok: false,
          text:
            json.error ||
            `❌ Không thể cập nhật SSH Host Key cho máy chủ ${srv.hostname}.`,
        });
        return;
      }

      setTofuFeedback({
        ok: true,
        text:
          action === 'approve_new'
            ? `✅ Đã xác nhận & ghim SSH Host Key mới cho "${srv.hostname}" (${
                json.host_key_fingerprint || 'VERIFIED'
              }).`
            : `✅ Đã làm mới trạng thái khóa định danh SSH TOFU cho "${srv.hostname}".`,
      });
      await loadData();
    } catch (err) {
      setTofuFeedback({
        ok: false,
        text: `❌ ${(err as Error).message || 'Lỗi kết nối khi xử lý SSH Host Key.'}`,
      });
    } finally {
      setHostKeyBusyId(null);
    }
  };

  const renderHostKeyPinning = (
    srv: ExtendedServer,
    variant: 'mobile' | 'desktop'
  ) => {
    const status = srv.host_key_status || 'UNPINNED';
    const isBusy = hostKeyBusyId === srv.id;

    if (status === 'MISMATCH') {
      return (
        <div className="mt-2 space-y-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-rose-500/20 border border-rose-500/50 text-[11px] font-bold text-rose-200 animate-pulse">
              🚨 ĐỔI HOST KEY BẤT THƯỜNG!
            </span>
          </div>
          <div className="p-2.5 rounded-xl bg-rose-950/60 border border-rose-500/40 text-[11px] space-y-1.5 max-w-md">
            <div>
              <span className="text-slate-400">Khóa cũ đã ghim: </span>
              <span className="font-mono text-slate-200 break-all">
                {srv.host_key_fingerprint || '—'}
              </span>
            </div>
            <div>
              <span className="text-rose-300 font-medium">
                Khóa mới phát hiện:{' '}
              </span>
              <span className="font-mono text-amber-300 break-all">
                {srv.host_key_pending_fingerprint ||
                  'Không khớp với dấu vân tay đã ghim'}
              </span>
            </div>

            {userRole === 'ADMIN' ? (
              <div className="pt-1 flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={isBusy}
                  onClick={() => void handleHostKeyAction(srv, 'approve_new')}
                  className="min-h-[36px] px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-50 text-white font-semibold inline-flex items-center gap-1.5 shadow-sm transition-colors"
                >
                  <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                  <span>
                    {isBusy
                      ? 'Đang xác nhận khóa...'
                      : 'Xác nhận Host Key mới'}
                  </span>
                </button>
              </div>
            ) : (
              <div className="text-rose-300/90 italic pt-0.5">
                Cần quyền Quản trị viên (ADMIN) để xác minh &amp; phê duyệt Host
                Key mới.
              </div>
            )}
          </div>
        </div>
      );
    }

    if (status === 'VERIFIED') {
      return (
        <div className="mt-1.5 flex flex-wrap items-center gap-1.5 min-w-0">
          <span
            title={`Đã ghim & xác thực khóa SSH TOFU: ${
              srv.host_key_fingerprint || ''
            }`}
            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-emerald-500/10 border border-emerald-500/30 text-[11px] font-mono text-emerald-300 max-w-full"
          >
            <span className="shrink-0">🔒 TOFU:</span>
            <span className="truncate">
              {formatTofuShort(srv.host_key_fingerprint)}
            </span>
          </span>
          {userRole === 'ADMIN' && (
            <button
              type="button"
              disabled={isBusy}
              onClick={() => void handleHostKeyAction(srv, 'reset_tofu')}
              title="Quét lại & đặt lại khóa SSH TOFU (Reset TOFU)"
              aria-label={`Quét lại khóa SSH TOFU cho ${srv.hostname}`}
              className={`${
                variant === 'mobile'
                  ? 'min-h-[36px] min-w-[36px] p-2'
                  : 'min-h-[28px] min-w-[28px] p-1.5'
              } inline-flex items-center justify-center rounded-md bg-slate-800/80 hover:bg-slate-700 text-slate-400 hover:text-cyan-300 border border-slate-700/80 disabled:opacity-50 transition-colors shrink-0`}
            >
              <RefreshCw
                className={`w-3 h-3 ${
                  isBusy ? 'animate-spin text-cyan-300' : ''
                }`}
              />
            </button>
          )}
        </div>
      );
    }

    return (
      <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
        <span
          title="Dấu vân tay SSH Host Key sẽ được tự động lưu ghim (Trust On First Use) ngay ở lần kết nối SSH đầu tiên"
          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-amber-500/10 border border-amber-500/25 text-[11px] text-amber-200/90"
        >
          ⏳ TOFU: Tự ghim ở lần kết nối đầu
        </span>
      </div>
    );
  };

  const renderExtendedHostingBadges = (srv: ExtendedServer) => {
    const hasMail = srv.backup_mailboxes === 1;
    const hasCron = srv.backup_cronjobs === 1;
    const hasVhost = srv.backup_vhost_configs === 1;
    if (!hasMail && !hasCron && !hasVhost) return null;

    return (
      <div className="flex flex-wrap items-center gap-1 mt-1.5">
        {hasMail && (
          <span
            title="Sao lưu Hộp thư Email (Maildir / IMAP)"
            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 text-[10px] font-medium whitespace-nowrap"
          >
            📬 Mail
          </span>
        )}
        {hasCron && (
          <span
            title="Sao lưu Lịch Crontab của User"
            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 text-[10px] font-medium whitespace-nowrap"
          >
            ⏰ Cron
          </span>
        )}
        {hasVhost && (
          <span
            title="Sao lưu Cấu hình Webserver Vhost & SSL"
            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-violet-500/15 text-violet-300 border border-violet-500/30 text-[10px] font-medium whitespace-nowrap"
          >
            🔒 Vhost
          </span>
        )}
      </div>
    );
  };

  const getGroupBadgeClass = (groupName?: string) => {
    const clean = (groupName || '').trim();
    const found = serverGroups.find(
      (g) => g.name.toLowerCase() === clean.toLowerCase()
    );
    const color: ServerGroupColor = found?.color || 'blue';
    return GROUP_COLOR_CLASSES[color] || GROUP_COLOR_CLASSES.blue;
  };

  const renderUserFilterSummary = (srv: ExtendedServer) => {
    const excluded = parseExcludedUsersJson(srv.excluded_users_json);
    const cached = parseDiscoveredDomainsCacheJson(
      srv.discovered_users_cache_json
    );
    const accounts = groupDomainsIntoSelectableAccounts(cached, srv.panel_type);
    const totalAcc = accounts.length;
    const excludedCount = excluded.length;

    if (excludedCount === 0 && totalAcc === 0) {
      return null;
    }

    if (excludedCount === 0) {
      return (
        <span
          title="Sao lưu toàn bộ User / Tài khoản trên máy chủ này"
          className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[10px] font-medium whitespace-nowrap"
        >
          👥 {totalAcc}/{totalAcc} User
        </span>
      );
    }

    const activeAccCount =
      totalAcc > 0
        ? accounts.filter(
            (a) =>
              !excluded.some(
                (ex) => ex.toLowerCase() === a.key.toLowerCase()
              )
          ).length
        : null;

    return (
      <span
        title={`Đang bỏ qua ${excludedCount} User: ${excluded.join(', ')}`}
        className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/35 text-[10px] font-medium whitespace-nowrap"
      >
        👥{' '}
        {activeAccCount !== null
          ? `Backup ${activeAccCount}/${totalAcc} User`
          : `Bỏ qua ${excludedCount} User`}
      </span>
    );
  };

  const mismatchServers = servers.filter(
    (s) => s.host_key_status === 'MISMATCH'
  );

  const ungroupedCount = servers.filter(
    (s) => !(s.group_name || '').trim()
  ).length;

  const filteredServers = servers.filter((srv) => {
    const grp = (srv.group_name || '').trim();
    if (selectedGroupFilter === 'UNGROUPED' && grp !== '') return false;
    if (
      selectedGroupFilter !== 'ALL' &&
      selectedGroupFilter !== 'UNGROUPED' &&
      grp.toLowerCase() !== selectedGroupFilter.toLowerCase()
    ) {
      return false;
    }

    const q = serverSearchQuery.trim().toLowerCase();
    if (!q) return true;
    return (
      srv.hostname.toLowerCase().includes(q) ||
      srv.ip_address.toLowerCase().includes(q) ||
      grp.toLowerCase().includes(q) ||
      (srv.notes || '').toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-base sm:text-lg font-bold text-white flex items-center gap-2">
            <Server className="w-5 h-5 text-blue-400 shrink-0" />
            <span>Quản lý Máy chủ VPS Đa Control Panel</span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Kết nối Agentless Pull qua SSH Root, phân nhóm máy chủ và chọn lọc User sao lưu linh hoạt với Zero-Impact (nice/ionice).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void loadData()}
            className="flex-1 sm:flex-initial justify-center whitespace-nowrap min-h-[40px] inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5 shrink-0" />
            Làm mới
          </button>
          {userRole === 'ADMIN' && (
            <>
              <button
                type="button"
                onClick={() => {
                  setEditingGroup(null);
                  setGroupFormName('');
                  setGroupFormColor('blue');
                  setGroupFormDesc('');
                  setShowGroupModal(true);
                }}
                className="flex-1 sm:flex-initial justify-center whitespace-nowrap min-h-[40px] inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 transition-colors"
              >
                <FolderKanban className="w-4 h-4 text-cyan-400 shrink-0" />
                Quản lý Nhóm ({serverGroups.length})
              </button>
              <button
                type="button"
                onClick={() => setShowKeyModal(true)}
                className="flex-1 sm:flex-initial justify-center whitespace-nowrap min-h-[40px] inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors"
              >
                <KeyRound className="w-4 h-4 text-amber-400 shrink-0" />
                Quản lý SSH Keys ({sshKeys.length})
              </button>
              <button
                type="button"
                onClick={openAddServer}
                className="w-full sm:w-auto flex-1 sm:flex-initial justify-center whitespace-nowrap min-h-[40px] inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white shadow-lg shadow-blue-600/20 transition-colors"
              >
                <Plus className="w-4 h-4 shrink-0" />
                Thêm Máy chủ VPS
              </button>
            </>
          )}
        </div>
      </div>

      {/* Group Filter Tabs & Search Bar */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-3.5 sm:p-4 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <button
              type="button"
              onClick={() => setSelectedGroupFilter('ALL')}
              className={`px-3 py-1.5 rounded-lg border font-medium transition-colors ${
                selectedGroupFilter === 'ALL'
                  ? 'bg-blue-600 text-white border-blue-500'
                  : 'bg-slate-950 text-slate-300 border-slate-800 hover:border-slate-700'
              }`}
            >
              Tất cả ({servers.length})
            </button>
            {serverGroups.map((g) => {
              const active =
                selectedGroupFilter.toLowerCase() === g.name.toLowerCase();
              const count = servers.filter(
                (s) =>
                  (s.group_name || '').trim().toLowerCase() ===
                  g.name.toLowerCase()
              ).length;
              return (
                <button
                  key={g.id}
                  type="button"
                  onClick={() => setSelectedGroupFilter(g.name)}
                  className={`px-3 py-1.5 rounded-lg border font-medium inline-flex items-center gap-1.5 transition-colors ${
                    active
                      ? 'bg-blue-600 text-white border-blue-500'
                      : `${
                          GROUP_COLOR_CLASSES[g.color] ||
                          GROUP_COLOR_CLASSES.blue
                        } hover:opacity-90`
                  }`}
                >
                  <span>📁 {g.name}</span>
                  <span className="opacity-80 font-mono text-[11px]">
                    ({count})
                  </span>
                </button>
              );
            })}
            {ungroupedCount > 0 && serverGroups.length > 0 && (
              <button
                type="button"
                onClick={() => setSelectedGroupFilter('UNGROUPED')}
                className={`px-3 py-1.5 rounded-lg border font-medium transition-colors ${
                  selectedGroupFilter === 'UNGROUPED'
                    ? 'bg-blue-600 text-white border-blue-500'
                    : 'bg-slate-950 text-slate-400 border-slate-800 hover:border-slate-700'
                }`}
              >
                Chưa phân nhóm ({ungroupedCount})
              </button>
            )}
          </div>

          <div className="flex items-center gap-2">
            {userRole !== 'VIEWER' &&
              selectedGroupFilter !== 'ALL' &&
              filteredServers.length > 0 && (
                <button
                  type="button"
                  onClick={() => void handleBatchBackupGroup(filteredServers)}
                  className="min-h-[36px] px-3 py-1.5 rounded-lg bg-emerald-600/20 hover:bg-emerald-600 text-emerald-300 hover:text-white border border-emerald-500/35 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
                >
                  <Play className="w-3.5 h-3.5 fill-current shrink-0" />
                  <span>Sao lưu cả nhóm ({filteredServers.length})</span>
                </button>
              )}
            <input
              type="text"
              value={serverSearchQuery}
              onChange={(e) => setServerSearchQuery(e.target.value)}
              placeholder="Tìm Hostname, IP, Nhóm..."
              className="w-full sm:w-56 min-h-[36px] bg-slate-950 border border-slate-800 focus:border-blue-500 rounded-lg px-3 py-1.5 text-xs text-white outline-none"
            />
          </div>
        </div>
      </div>

      {tofuFeedback && (
        <div
          className={`p-3.5 rounded-xl border text-xs flex items-start justify-between gap-3 ${
            tofuFeedback.ok
              ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-200'
              : 'bg-rose-500/15 border-rose-500/35 text-rose-200'
          }`}
        >
          <span className="break-words">{tofuFeedback.text}</span>
          <button
            type="button"
            onClick={() => setTofuFeedback(null)}
            aria-label="Đóng thông báo"
            className="text-slate-400 hover:text-white shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Top Security Alert Banner when any server has SSH Host Key MISMATCH */}
      {mismatchServers.length > 0 && (
        <div className="p-4 sm:p-5 rounded-2xl bg-gradient-to-r from-rose-950/80 via-rose-950/50 to-slate-900 border border-rose-500/50 space-y-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2 text-rose-200 font-bold text-sm">
            <ShieldAlert className="w-5 h-5 text-rose-400 animate-pulse shrink-0" />
            <span>
              🚨 Cảnh báo Bảo mật SSH TOFU: Phát hiện {mismatchServers.length}{' '}
              máy chủ VPS đổi Host Key bất thường!
            </span>
          </div>
          <p className="text-rose-100/90 leading-relaxed">
            Hệ thống đã tự động khóa tạm thời phiên kết nối SSH tới:{' '}
            <strong className="font-mono text-white">
              {mismatchServers
                .map((m) => `${m.hostname} (${m.ip_address})`)
                .join(', ')}
            </strong>{' '}
            để chống nguy cơ tấn công xen giữa Man-in-the-Middle (MITM). Chỉ bấm{' '}
            <strong>&quot;Xác nhận Host Key mới&quot;</strong> nếu bạn vừa chủ
            động cài đặt lại hệ điều hành (Reinstall OS) hoặc di chuyển IP máy
            chủ.
          </p>
        </div>
      )}

      {/* Mobile & Tablet Server Cards (< lg) */}
      <div className="lg:hidden">
        {loading ? (
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-8 text-center text-xs text-slate-500">
            Đang tải danh sách máy chủ...
          </div>
        ) : filteredServers.length === 0 ? (
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-8 text-center text-xs text-slate-500">
            Không có máy chủ VPS nào khớp bộ lọc hiện tại.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
            {filteredServers.map((srv) => (
              <div
                key={srv.id}
                className={`bg-slate-900 border rounded-2xl p-4 space-y-3.5 flex flex-col justify-between ${
                  srv.host_key_status === 'MISMATCH'
                    ? 'border-rose-500/50'
                    : 'border-slate-800'
                }`}
              >
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-medium mb-0.5">
                        <span
                          className={`w-2 h-2 rounded-full shrink-0 ${
                            srv.status === 'ONLINE'
                              ? 'bg-emerald-400'
                              : srv.status === 'BACKUP_RUNNING'
                              ? 'bg-blue-400 animate-ping'
                              : 'bg-rose-400'
                          }`}
                        />
                        <span
                          className={
                            srv.status === 'ONLINE'
                              ? 'text-emerald-400'
                              : srv.status === 'BACKUP_RUNNING'
                              ? 'text-blue-400'
                              : 'text-rose-400'
                          }
                        >
                          {srv.status === 'ONLINE'
                            ? 'ONLINE'
                            : srv.status === 'BACKUP_RUNNING'
                            ? 'ĐANG SAO LƯU'
                            : srv.status}
                        </span>
                        {srv.group_name && (
                          <span
                            className={`text-[10px] px-1.5 py-0.5 rounded border shrink-0 ${getGroupBadgeClass(
                              srv.group_name
                            )}`}
                          >
                            📁 {srv.group_name}
                          </span>
                        )}
                        {srv.is_mock === 1 && (
                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 shrink-0">
                            Demo Mode
                          </span>
                        )}
                      </div>
                      <div className="font-bold text-sm text-white break-all">
                        {srv.hostname}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5 mt-1">
                        {renderUserFilterSummary(srv)}
                      </div>
                      {renderExtendedHostingBadges(srv)}
                    </div>

                    <span
                      title={PANEL_LABELS[srv.panel_type] || srv.panel_type}
                      className={`px-2.5 py-1 rounded-md border font-semibold text-[11px] shrink-0 ${getPanelBadgeClass(
                        srv.panel_type
                      )}`}
                    >
                      {PANEL_LABELS[srv.panel_type] || srv.panel_type}
                    </span>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs bg-slate-950/70 border border-slate-800/80 rounded-xl p-3">
                    <div className="min-w-0">
                      <div className="text-[10px] text-slate-500 uppercase tracking-wide">
                        SSH Endpoint
                      </div>
                      <div className="text-slate-200 font-mono break-all mt-0.5">
                        {srv.ssh_user}@{srv.ip_address}:{srv.ssh_port}
                      </div>
                    </div>

                    <div className="min-w-0">
                      <div className="text-[10px] text-slate-500 uppercase tracking-wide">
                        Volume & Băng thông
                      </div>
                      <div className="text-slate-200 font-medium break-words mt-0.5">
                        {srv.assigned_volume_name || 'Auto Routing'}
                      </div>
                      <div className="text-[11px] font-mono text-slate-400">
                        {srv.bw_limit_kbps > 0
                          ? `${(srv.bw_limit_kbps / 1024).toFixed(1)} MB/s (${srv.bw_limit_kbps} KB/s)`
                          : 'Không giới hạn'}
                      </div>
                    </div>

                    <div className="min-w-0">
                      <div className="text-[10px] text-slate-500 uppercase tracking-wide">
                        SSH Private Key
                      </div>
                      <div className="text-[11px] font-mono text-slate-300 break-all mt-0.5">
                        {srv.ssh_key_path || 'Mặc định (/root/.ssh)'}
                      </div>
                    </div>

                    <div className="min-w-0">
                      <div className="text-[10px] text-slate-500 uppercase tracking-wide">
                        Snapshots / Lần cuối
                      </div>
                      <div className="text-slate-200 font-medium mt-0.5">
                        {srv.snapshots_count || 0} bản sao lưu
                      </div>
                      <div className="text-[11px] text-slate-500">
                        {formatDateTime(srv.last_backup_at)}
                      </div>
                    </div>

                    <div className="sm:col-span-2 pt-2 border-t border-slate-800/80 min-w-0">
                      <div className="text-[10px] text-slate-500 uppercase tracking-wide">
                        Định danh Khóa SSH Host Key (TOFU Pinning)
                      </div>
                      {renderHostKeyPinning(srv, 'mobile')}
                    </div>
                  </div>
                </div>

                <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-center gap-2 text-xs">
                  {userRole === 'VIEWER' ? (
                    <span className="text-[11px] text-slate-500 italic py-1">
                      Chế độ Xem giám sát NOC (Read-Only)
                    </span>
                  ) : (
                    <>
                      <button
                        type="button"
                        onClick={() => void handleTestDiscovery(srv, true)}
                        className="min-h-[40px] inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 transition-colors"
                      >
                        <Users className="w-3.5 h-3.5 shrink-0" />
                        Chọn User / Quét
                      </button>
                      <button
                        type="button"
                        disabled={srv.host_key_status === 'MISMATCH'}
                        onClick={() => void handleStartBackup(srv)}
                        title={
                          srv.host_key_status === 'MISMATCH'
                            ? 'Đã chặn sao lưu do lệch khóa SSH TOFU — Vui lòng xác nhận Host Key mới trước'
                            : undefined
                        }
                        className="min-h-[40px] inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-600/20 hover:bg-emerald-600 text-emerald-300 hover:text-white border border-emerald-500/30 font-medium disabled:opacity-45 disabled:cursor-not-allowed transition-colors"
                      >
                        <Play className="w-3.5 h-3.5 fill-current shrink-0" />
                        Sao lưu ngay
                      </button>
                    </>
                  )}
                  {userRole === 'ADMIN' && (
                    <>
                      <button
                        type="button"
                        onClick={() => openEditServer(srv)}
                        className="min-h-[40px] inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors"
                      >
                        <Edit3 className="w-3.5 h-3.5 shrink-0" />
                        Sửa
                      </button>
                      <button
                        type="button"
                        onClick={() => void deleteServer(srv)}
                        aria-label={`Xóa máy chủ ${srv.hostname}`}
                        className="ml-auto min-h-[40px] min-w-[40px] px-2.5 py-2 inline-flex items-center justify-center rounded-lg bg-slate-800 hover:bg-rose-600/30 text-rose-400 border border-slate-700/80 transition-colors"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Desktop Servers Table (>= lg) */}
      <div className="hidden lg:block bg-slate-900 border border-slate-800 rounded-2xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[960px] text-left text-xs">
            <thead>
              <tr className="bg-slate-950/70 text-slate-400 border-b border-slate-800">
                <th className="p-4 font-medium">Máy chủ Hostname / Nhóm</th>
                <th className="p-4 font-medium">Control Panel &amp; User Backup</th>
                <th className="p-4 font-medium">Phân vùng Đang lưu</th>
                <th className="p-4 font-medium">Giới hạn Băng thông</th>
                <th className="p-4 font-medium">Snapshots / Lần cuối</th>
                <th className="p-4 font-medium text-right">Thao tác</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {loading ? (
                <tr>
                  <td colSpan={6} className="p-8 text-center text-slate-500">
                    Đang tải danh sách máy chủ...
                  </td>
                </tr>
              ) : filteredServers.length === 0 ? (
                <tr>
                  <td colSpan={6} className="p-8 text-center text-slate-500">
                    Không có máy chủ VPS nào khớp bộ lọc hiện tại.
                  </td>
                </tr>
              ) : (
                filteredServers.map((srv) => (
                  <tr
                    key={srv.id}
                    className={
                      srv.host_key_status === 'MISMATCH'
                        ? 'bg-rose-950/15 hover:bg-rose-950/25'
                        : 'hover:bg-slate-800/30'
                    }
                  >
                    <td className="p-4 align-top">
                      <div className="font-semibold text-sm text-white flex flex-wrap items-center gap-2">
                        <span
                          className={`w-2 h-2 rounded-full shrink-0 ${
                            srv.status === 'ONLINE'
                              ? 'bg-emerald-400'
                              : srv.status === 'BACKUP_RUNNING'
                              ? 'bg-blue-400 animate-ping'
                              : 'bg-rose-400'
                          }`}
                        />
                        <span>{srv.hostname}</span>
                        {srv.group_name && (
                          <span
                            className={`text-[10px] px-2 py-0.5 rounded border font-medium ${getGroupBadgeClass(
                              srv.group_name
                            )}`}
                          >
                            📁 {srv.group_name}
                          </span>
                        )}
                        {srv.is_mock === 1 && (
                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                            Demo Mode
                          </span>
                        )}
                      </div>
                      <div className="text-slate-400 font-mono mt-0.5">
                        {srv.ssh_user}@{srv.ip_address}:{srv.ssh_port}
                      </div>
                      {renderHostKeyPinning(srv, 'desktop')}
                    </td>

                    <td className="p-4 align-top">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          title={PANEL_LABELS[srv.panel_type] || srv.panel_type}
                          className={`inline-block px-2.5 py-1 rounded-md border font-semibold text-[11px] ${getPanelBadgeClass(
                            srv.panel_type
                          )}`}
                        >
                          {PANEL_LABELS[srv.panel_type] || srv.panel_type}
                        </span>
                        {renderUserFilterSummary(srv)}
                      </div>
                      {renderExtendedHostingBadges(srv)}
                    </td>

                    <td className="p-4">
                      <div className="text-slate-200 font-medium">
                        {srv.assigned_volume_name || 'Tự động chọn'}
                      </div>
                      <div className="text-[11px] font-mono text-slate-500">
                        {srv.assigned_volume_path || ''}
                      </div>
                    </td>

                    <td className="p-4 text-slate-300 font-mono">
                      {srv.bw_limit_kbps > 0
                        ? `${(srv.bw_limit_kbps / 1024).toFixed(1)} MB/s (${srv.bw_limit_kbps} KB/s)`
                        : 'Không giới hạn'}
                    </td>

                    <td className="p-4">
                      <div className="text-slate-200 font-medium">
                        {srv.snapshots_count || 0} bản sao lưu
                      </div>
                      <div className="text-[11px] text-slate-500">
                        {formatDateTime(srv.last_backup_at)}
                      </div>
                    </td>

                    <td className="p-4">
                      <div className="flex items-center justify-end gap-2">
                        {userRole === 'VIEWER' ? (
                          <span className="text-[11px] text-slate-500 italic">
                            Chỉ xem (NOC)
                          </span>
                        ) : (
                          <>
                            <button
                              type="button"
                              onClick={() => void handleTestDiscovery(srv, true)}
                              title="Kiểm tra kết nối SSH, Quét Domain & Tick chọn User sao lưu"
                              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 whitespace-nowrap"
                            >
                              <Users className="w-3.5 h-3.5" />
                              Chọn User / Quét
                            </button>
                            <button
                              type="button"
                              disabled={srv.host_key_status === 'MISMATCH'}
                              onClick={() => void handleStartBackup(srv)}
                              title={
                                srv.host_key_status === 'MISMATCH'
                                  ? 'Đã chặn sao lưu do lệch khóa SSH TOFU — Vui lòng xác nhận Host Key mới trước'
                                  : undefined
                              }
                              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-600/20 hover:bg-emerald-600 text-emerald-300 hover:text-white border border-emerald-500/30 font-medium disabled:opacity-45 disabled:cursor-not-allowed transition-colors whitespace-nowrap"
                            >
                              <Play className="w-3.5 h-3.5 fill-current" />
                              Backup ngay
                            </button>
                          </>
                        )}
                        {userRole === 'ADMIN' && (
                          <>
                            <button
                              type="button"
                              onClick={() => openEditServer(srv)}
                              title="Chỉnh sửa cấu hình máy chủ"
                              className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300"
                            >
                              <Edit3 className="w-3.5 h-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={() => void deleteServer(srv)}
                              title="Xóa máy chủ"
                              className="p-1.5 rounded-lg bg-slate-800 hover:bg-rose-600/30 text-rose-400"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Add/Edit Server Modal */}
      {showServerModal && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-xl w-full p-4 sm:p-6 space-y-5 max-h-[calc(100dvh-2rem)] overflow-y-auto">
            <div className="flex items-start justify-between gap-3">
              <h3 className="text-base font-bold text-white break-all">
                {editingServer
                  ? `Chỉnh sửa Máy chủ ${editingServer.hostname}`
                  : 'Thêm Máy chủ VPS Mới'}
              </h3>
              <button
                type="button"
                onClick={() => setShowServerModal(false)}
                aria-label="Đóng"
                className="h-10 w-10 inline-flex items-center justify-center rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 shrink-0"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={saveServer} className="space-y-4 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="flex flex-col justify-between">
                  <label className="block text-slate-300 mb-1 font-medium">
                    Hostname (Định danh thư mục NAS) *
                  </label>
                  <input
                    required
                    disabled={Boolean(
                      editingServer &&
                        Number(editingServer.snapshots_count || 0) > 0
                    )}
                    value={form.hostname}
                    onChange={(e) =>
                      setForm({ ...form, hostname: e.target.value })
                    }
                    placeholder="vps01.example.com"
                    className="w-full min-h-[42px] bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-white disabled:opacity-60 disabled:cursor-not-allowed"
                  />
                  {editingServer &&
                    Number(editingServer.snapshots_count || 0) > 0 && (
                      <p className="text-[11px] text-amber-300/90 mt-1">
                        Đã khóa đổi Hostname để bảo toàn cây thư mục Hardlink
                        Snapshot hiện có trên NAS.
                      </p>
                    )}
                </div>
                <div className="flex flex-col justify-between">
                  <label className="block text-slate-300 mb-1 font-medium">
                    Loại Control Panel *
                  </label>
                  <select
                    value={form.panel_type}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        panel_type: e.target.value as PanelType,
                      })
                    }
                    className="w-full min-h-[42px] bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-white"
                  >
                    {PANEL_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div className="sm:col-span-2 flex flex-col justify-between">
                  <label className="block text-slate-300 mb-1 font-medium">
                    Địa chỉ IP / Tailscale IP *
                  </label>
                  <input
                    required
                    value={form.ip_address}
                    onChange={(e) =>
                      setForm({ ...form, ip_address: e.target.value })
                    }
                    placeholder="103.221.220.10"
                    className="w-full min-h-[42px] bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-white font-mono"
                  />
                </div>
                <div className="flex flex-col justify-between">
                  <label className="block text-slate-300 mb-1 font-medium">
                    SSH Port
                  </label>
                  <input
                    type="number"
                    value={form.ssh_port}
                    onChange={(e) =>
                      setForm({ ...form, ssh_port: Number(e.target.value) })
                    }
                    className="w-full min-h-[42px] bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-white font-mono"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="flex flex-col justify-between">
                  <label className="block text-slate-300 mb-1 font-medium">
                    Đường dẫn SSH Private Key trên NAS
                  </label>
                  <div>
                    <input
                      list="ssh-keys-list"
                      value={form.ssh_key_path}
                      onChange={(e) =>
                        setForm({ ...form, ssh_key_path: e.target.value })
                      }
                      placeholder="/root/.ssh/id_ed25519"
                      className="w-full min-h-[42px] bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-white font-mono"
                    />
                    <datalist id="ssh-keys-list">
                      {sshKeys.map((k) => (
                        <option key={k.id} value={k.private_key_path}>
                          {k.name}
                        </option>
                      ))}
                    </datalist>
                  </div>
                </div>

                <div className="flex flex-col justify-between">
                  <label className="block text-slate-300 mb-1 font-medium">
                    Giới hạn Băng thông (--bwlimit KB/s)
                  </label>
                  <input
                    type="number"
                    value={form.bw_limit_kbps}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        bw_limit_kbps: Number(e.target.value),
                      })
                    }
                    className="w-full min-h-[42px] bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-white font-mono"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-slate-300 mb-1 font-medium">
                    Nhóm Máy chủ (Tùy chọn)
                  </label>
                  <input
                    list="server-groups-list"
                    value={form.group_name}
                    onChange={(e) =>
                      setForm({ ...form, group_name: e.target.value })
                    }
                    placeholder="VD: Cụm Hosting VN, Khách hàng VIP..."
                    className="w-full min-h-[42px] bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-white"
                  />
                  <datalist id="server-groups-list">
                    {serverGroups.map((g) => (
                      <option key={g.id} value={g.name}>
                        {g.description || g.name}
                      </option>
                    ))}
                  </datalist>
                </div>

                <div>
                  <label className="block text-slate-300 mb-1 font-medium">
                    Phân vùng lưu trữ NAS chỉ định
                  </label>
                  <select
                    value={form.assigned_volume_id}
                    onChange={(e) =>
                      setForm({ ...form, assigned_volume_id: e.target.value })
                    }
                    className="w-full min-h-[42px] bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-white"
                  >
                    <option value="">Tự động gán Volume ACTIVE ưu tiên cao nhất</option>
                    {volumes.map((v) => (
                      <option key={v.id} value={v.id}>
                        {v.name} ({v.mount_path}) — {v.status}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-2.5">
                <div className="font-semibold text-slate-200">
                  Sao lưu Mở rộng Hệ thống Hosting (Tùy chọn)
                </div>

                <label className="flex items-start gap-2.5 p-2.5 rounded-lg bg-slate-900/70 border border-slate-800/80 hover:border-cyan-500/30 cursor-pointer transition-colors">
                  <input
                    type="checkbox"
                    checked={form.backup_mailboxes === 1}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        backup_mailboxes: e.target.checked ? 1 : 0,
                      })
                    }
                    className="mt-0.5 shrink-0 rounded border-slate-700"
                  />
                  <div className="min-w-0 space-y-0.5">
                    <div className="font-semibold text-cyan-200 break-words">
                      📬 Hộp thư Email (Maildir / IMAP)
                    </div>
                    <p className="text-[11px] text-slate-400 italic leading-relaxed break-words">
                      Sao lưu tăng dần Hard-Link toàn bộ hộp thư tên miền
                    </p>
                  </div>
                </label>

                <label className="flex items-start gap-2.5 p-2.5 rounded-lg bg-slate-900/70 border border-slate-800/80 hover:border-amber-500/30 cursor-pointer transition-colors">
                  <input
                    type="checkbox"
                    checked={form.backup_cronjobs === 1}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        backup_cronjobs: e.target.checked ? 1 : 0,
                      })
                    }
                    className="mt-0.5 shrink-0 rounded border-slate-700"
                  />
                  <div className="min-w-0 space-y-0.5">
                    <div className="font-semibold text-amber-200 break-words">
                      ⏰ Lịch Crontab của User
                    </div>
                    <p className="text-[11px] text-slate-400 italic leading-relaxed break-words">
                      Trích xuất lịch chạy định kỳ của từng tài khoản Linux
                    </p>
                  </div>
                </label>

                <label className="flex items-start gap-2.5 p-2.5 rounded-lg bg-slate-900/70 border border-slate-800/80 hover:border-violet-500/30 cursor-pointer transition-colors">
                  <input
                    type="checkbox"
                    checked={form.backup_vhost_configs === 1}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        backup_vhost_configs: e.target.checked ? 1 : 0,
                      })
                    }
                    className="mt-0.5 shrink-0 rounded border-slate-700"
                  />
                  <div className="min-w-0 space-y-0.5">
                    <div className="font-semibold text-violet-200 break-words">
                      🔒 Cấu hình Webserver Vhost &amp; SSL
                    </div>
                    <p className="text-[11px] text-slate-400 italic leading-relaxed break-words">
                      Lưu cấu hình Nginx/Apache/OpenLiteSpeed &amp; SSL của từng miền
                    </p>
                  </div>
                </label>
              </div>

              <label className="flex items-start gap-2.5 p-3 rounded-lg bg-slate-950 border border-slate-800 cursor-pointer">
                <input
                  type="checkbox"
                  checked={form.is_mock}
                  onChange={(e) =>
                    setForm({ ...form, is_mock: e.target.checked })
                  }
                  className="mt-0.5 shrink-0 rounded border-slate-700"
                />
                <span className="text-slate-300">
                  Chế độ <strong>Demo Mô phỏng (Mock Adapter)</strong> — Dùng để chạy thử luồng Backup/Restore/Diff trên máy Local không cần SSH thật.
                </span>
              </label>

              <div>
                <label className="block text-slate-300 mb-1 font-medium">
                  Mẫu loại trừ file riêng cho VPS này (Tùy chọn — mỗi dòng 1 mẫu)
                </label>
                <textarea
                  rows={3}
                  value={form.custom_excludes}
                  onChange={(e) =>
                    setForm({ ...form, custom_excludes: e.target.value })
                  }
                  placeholder={
                    'Ví dụ:\nwp-content/uploads/wc-logs/\nbackup-*.zip'
                  }
                  className="w-full bg-slate-950 border border-slate-700 focus:border-blue-500 rounded-lg px-3 py-2 text-white font-mono text-xs outline-none"
                />
                <p className="text-[11px] text-slate-500 mt-1 leading-relaxed">
                  Các mẫu đường dẫn tại đây sẽ được tự động gộp chung với{' '}
                  <Link
                    href="/settings"
                    className="text-cyan-400 hover:underline"
                  >
                    Bộ lọc loại trừ toàn cục (Global Exclude Rules)
                  </Link>{' '}
                  khi chạy Rsync cho VPS này.
                </p>
              </div>

              <div>
                <label className="block text-slate-300 mb-1 font-medium">
                  Ghi chú kỹ thuật
                </label>
                <input
                  value={form.notes}
                  onChange={(e) => setForm({ ...form, notes: e.target.value })}
                  placeholder="Ghi chú cụm máy chủ, datacenter..."
                  className="w-full min-h-[42px] bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-white"
                />
              </div>

              <div className="flex flex-col-reverse sm:flex-row sm:justify-end gap-2 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setShowServerModal(false)}
                  className="w-full sm:w-auto min-h-[42px] px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300"
                >
                  Hủy
                </button>
                <button
                  type="submit"
                  className="w-full sm:w-auto min-h-[42px] px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold"
                >
                  Lưu Cấu hình VPS
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* SSH Key Manager Modal */}
      {showKeyModal && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-2xl w-full p-4 sm:p-6 space-y-5 max-h-[calc(100dvh-2rem)] overflow-y-auto">
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <KeyRound className="w-4 h-4 text-amber-400 shrink-0" />
                  <span>Quản lý Cặp Khóa SSH Kết nối VPS (/root/.ssh)</span>
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Tạo khóa Ed25519 trên NAS và copy lệnh cài đặt Public Key dán lên VPS trong 5 giây.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowKeyModal(false)}
                aria-label="Đóng"
                className="h-10 w-10 inline-flex items-center justify-center rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 shrink-0"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form
              onSubmit={handleGenerateKey}
              className="flex flex-col sm:flex-row gap-2.5 bg-slate-950 p-3.5 rounded-xl border border-slate-800 text-xs"
            >
              <input
                required
                value={keyName}
                onChange={(e) => setKeyName(e.target.value)}
                placeholder="Tên file key (VD: nas_sync_ed25519)"
                className="flex-1 min-w-0 min-h-[42px] bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-white font-mono"
              />
              <select
                value={keyType}
                onChange={(e) =>
                  setKeyType(e.target.value as 'ed25519' | 'rsa')
                }
                className="min-h-[42px] bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-white"
              >
                <option value="ed25519">Ed25519 (Khuyên dùng)</option>
                <option value="rsa">RSA 4096-bit</option>
              </select>
              <button
                type="submit"
                disabled={generatingKey}
                className="min-h-[42px] px-4 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-50 text-slate-950 font-semibold whitespace-nowrap"
              >
                {generatingKey ? 'Đang tạo...' : '+ Sinh Khóa SSH Mới'}
              </button>
            </form>

            <div className="space-y-3">
              {sshKeys.length === 0 ? (
                <div className="p-6 text-center text-xs text-slate-500 border border-dashed border-slate-800 rounded-xl">
                  Chưa có SSH Key nào được tạo trên giao diện. Nhấn nút &quot;+ Sinh Khóa SSH Mới&quot; phía trên.
                </div>
              ) : (
                sshKeys.map((k) => (
                  <div
                    key={k.id}
                    className="p-3.5 sm:p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2.5 text-xs"
                  >
                    <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2.5">
                      <div className="min-w-0 space-y-0.5">
                        <div className="font-semibold text-white break-words">
                          {k.name}
                        </div>
                        <div className="text-[11px] text-slate-400 font-mono break-all">
                          {k.private_key_path}
                        </div>
                        {k.fingerprint && (
                          <div className="text-[11px] text-slate-500 font-mono break-all">
                            {k.fingerprint}
                          </div>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => void copyCommand(k)}
                        className="w-full sm:w-auto justify-center min-h-[38px] shrink-0 whitespace-nowrap inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-600/20 text-blue-300 border border-blue-500/30 hover:bg-blue-600 hover:text-white transition-colors"
                      >
                        <Copy className="w-3.5 h-3.5 shrink-0" />
                        {copiedId === k.id
                          ? 'Đã copy lệnh cài VPS!'
                          : 'Copy lệnh gán lên VPS'}
                      </button>
                    </div>
                    <pre className="p-2.5 rounded bg-slate-900 text-[11px] text-slate-300 overflow-x-auto whitespace-pre-wrap break-all font-mono">
                      {k.public_key}
                    </pre>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Server Group Manager Modal */}
      {showGroupModal && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-2xl w-full p-4 sm:p-6 space-y-5 max-h-[calc(100dvh-2rem)] overflow-y-auto">
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <FolderKanban className="w-4 h-4 text-cyan-400 shrink-0" />
                  <span>Quản lý Nhóm Máy chủ VPS</span>
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Tạo và phân loại máy chủ theo cụm Datacenter, dòng dịch vụ hoặc khách hàng để lọc và kích hoạt sao lưu hàng loạt.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowGroupModal(false)}
                aria-label="Đóng"
                className="h-10 w-10 inline-flex items-center justify-center rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 shrink-0"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form
              onSubmit={handleSaveGroup}
              className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-3 text-xs"
            >
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                <input
                  required
                  value={groupFormName}
                  onChange={(e) => setGroupFormName(e.target.value)}
                  placeholder="Tên nhóm (VD: Cụm Hosting VN)"
                  className="sm:col-span-2 min-h-[40px] bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-white"
                />
                <select
                  value={groupFormColor}
                  onChange={(e) =>
                    setGroupFormColor(e.target.value as ServerGroupColor)
                  }
                  className="min-h-[40px] bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-white"
                >
                  {GROUP_COLOR_OPTIONS.map((c) => (
                    <option key={c.value} value={c.value}>
                      {c.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="flex flex-col sm:flex-row gap-2.5">
                <input
                  value={groupFormDesc}
                  onChange={(e) => setGroupFormDesc(e.target.value)}
                  placeholder="Mô tả ngắn (tùy chọn)..."
                  className="flex-1 min-h-[40px] bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-white"
                />
                <div className="flex items-center gap-2 shrink-0">
                  {editingGroup && (
                    <button
                      type="button"
                      onClick={() => {
                        setEditingGroup(null);
                        setGroupFormName('');
                        setGroupFormColor('blue');
                        setGroupFormDesc('');
                      }}
                      className="min-h-[40px] px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300"
                    >
                      Hủy sửa
                    </button>
                  )}
                  <button
                    type="submit"
                    disabled={savingGroup}
                    className="min-h-[40px] px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white font-semibold whitespace-nowrap"
                  >
                    {savingGroup
                      ? 'Đang lưu...'
                      : editingGroup
                      ? 'Cập nhật Nhóm'
                      : '+ Tạo Nhóm Mới'}
                  </button>
                </div>
              </div>
            </form>

            <div className="space-y-2.5">
              {serverGroups.length === 0 ? (
                <div className="p-6 text-center text-xs text-slate-500 border border-dashed border-slate-800 rounded-xl">
                  Chưa có nhóm máy chủ nào. Nhập tên nhóm phía trên để tạo mới.
                </div>
              ) : (
                serverGroups.map((g) => {
                  const cnt = servers.filter(
                    (s) =>
                      (s.group_name || '').trim().toLowerCase() ===
                      g.name.toLowerCase()
                  ).length;
                  return (
                    <div
                      key={g.id}
                      className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 text-xs"
                    >
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`px-2.5 py-0.5 rounded border font-semibold ${
                              GROUP_COLOR_CLASSES[g.color] ||
                              GROUP_COLOR_CLASSES.blue
                            }`}
                          >
                            📁 {g.name}
                          </span>
                          <span className="text-slate-400 font-mono text-[11px]">
                            {cnt} máy chủ
                          </span>
                        </div>
                        {g.description && (
                          <div className="text-[11px] text-slate-400 break-words">
                            {g.description}
                          </div>
                        )}
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() => {
                            setEditingGroup(g);
                            setGroupFormName(g.name);
                            setGroupFormColor(g.color || 'blue');
                            setGroupFormDesc(g.description || '');
                          }}
                          className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
                        >
                          Sửa
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDeleteGroup(g)}
                          className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-rose-600/30 text-rose-400 border border-slate-700"
                        >
                          Xóa
                        </button>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {/* Test SSH, Panel Discovery & User Backup Selection Modal */}
      {testingServer &&
        (() => {
          const allDiscovered = testResult?.domains || [];
          const accounts = groupDomainsIntoSelectableAccounts(
            allDiscovered,
            testingServer.panel_type
          );
          const excludedLowerSet = new Set(
            excludedUsersDraft.map((u) => u.toLowerCase())
          );
          const selectedAccCount = accounts.filter(
            (a) => !excludedLowerSet.has(a.key.toLowerCase())
          ).length;
          const filteredAccounts = accounts.filter((acc) => {
            const q = userFilterSearch.trim().toLowerCase();
            if (!q) return true;
            return (
              acc.label.toLowerCase().includes(q) ||
              acc.systemUser.toLowerCase().includes(q) ||
              acc.domains.some((d) => d.domain.toLowerCase().includes(q))
            );
          });

          const toggleAccountSelection = (accountKey: string) => {
            setUserFilterSavedMsg(null);
            setExcludedUsersDraft((prev) => {
              const exists = prev.some(
                (item) => item.toLowerCase() === accountKey.toLowerCase()
              );
              if (exists) {
                return prev.filter(
                  (item) => item.toLowerCase() !== accountKey.toLowerCase()
                );
              }
              return [...prev, accountKey];
            });
          };

          return (
            <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
              <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-3xl w-full p-4 sm:p-6 space-y-4 max-h-[calc(100dvh-2rem)] overflow-y-auto">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <h3 className="text-sm sm:text-base font-bold text-white break-all">
                      Quét Tự động &amp; Chọn User Sao lưu (
                      {PANEL_LABELS[testingServer.panel_type] ||
                        testingServer.panel_type}
                      ) — {testingServer.hostname}
                    </h3>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Tick chọn hoặc bỏ chọn các User / Tài khoản cần đưa vào tiến trình sao lưu của máy chủ này.
                    </p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      disabled={testLoading}
                      onClick={() => void handleTestDiscovery(testingServer, false)}
                      className="min-h-[36px] px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 text-xs inline-flex items-center gap-1.5"
                    >
                      <RefreshCw
                        className={`w-3.5 h-3.5 ${
                          testLoading ? 'animate-spin' : ''
                        }`}
                      />
                      <span>Quét lại từ VPS</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setTestingServer(null)}
                      aria-label="Đóng"
                      className="h-10 w-10 inline-flex items-center justify-center rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 shrink-0"
                    >
                      <X className="w-5 h-5" />
                    </button>
                  </div>
                </div>

                {testLoading ? (
                  <div className="py-12 text-center text-xs text-slate-400">
                    Đang kết nối SSH và đọc dữ liệu cấu hình{' '}
                    {PANEL_LABELS[testingServer.panel_type] ||
                      testingServer.panel_type}
                    ...
                  </div>
                ) : testResult?.ok ? (
                  <div className="space-y-4 text-xs">
                    <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <div className="flex items-start sm:items-center gap-2 min-w-0">
                        <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5 sm:mt-0" />
                        <span className="break-words">
                          Kết nối SSH sẵn sàng ({testResult.ssh?.osInfo})
                          {testResult.ssh?.latencyMs
                            ? ` — Độ trễ: ${testResult.ssh.latencyMs}ms`
                            : ''}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] shrink-0">
                        {testResult.ssh?.uptime}
                      </span>
                    </div>

                    {/* Interactive User / Account Tick Selector */}
                    {accounts.length > 0 && (
                      <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3">
                        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                          <div>
                            <div className="font-semibold text-white flex items-center gap-2">
                              <Users className="w-4 h-4 text-cyan-400 shrink-0" />
                              <span>
                                Tùy chọn (Tick) User / Tài khoản sẽ Sao lưu (
                                {selectedAccCount}/{accounts.length} được chọn)
                              </span>
                            </div>
                            <p className="text-[11px] text-slate-400 mt-0.5">
                              Các User bị bỏ tick sẽ được bỏ qua hoàn toàn (cả mã nguồn, Database và Mail/Cron) khi chạy sao lưu.
                            </p>
                          </div>

                          {userRole === 'ADMIN' && (
                            <button
                              type="button"
                              disabled={savingUserFilter}
                              onClick={() => void handleSaveUserFilter()}
                              className="min-h-[38px] px-4 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-semibold whitespace-nowrap shrink-0 shadow-sm"
                            >
                              {savingUserFilter
                                ? 'Đang lưu...'
                                : '💾 Lưu danh sách User Sao lưu'}
                            </button>
                          )}
                        </div>

                        {userFilterSavedMsg && (
                          <div className="p-2.5 rounded-lg bg-emerald-500/15 border border-emerald-500/35 text-emerald-200 text-[11px]">
                            {userFilterSavedMsg}
                          </div>
                        )}

                        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                          <input
                            type="text"
                            value={userFilterSearch}
                            onChange={(e) =>
                              setUserFilterSearch(e.target.value)
                            }
                            placeholder="Tìm nhanh theo tên User hoặc Domain..."
                            className="w-full sm:w-64 min-h-[36px] bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-white outline-none"
                          />
                          {userRole === 'ADMIN' && (
                            <div className="flex items-center gap-2 shrink-0">
                              <button
                                type="button"
                                onClick={() => {
                                  setUserFilterSavedMsg(null);
                                  setExcludedUsersDraft([]);
                                }}
                                className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-emerald-300 border border-slate-700 text-[11px] font-medium"
                              >
                                ✓ Chọn tất cả ({accounts.length})
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  setUserFilterSavedMsg(null);
                                  setExcludedUsersDraft(
                                    accounts.map((a) => a.key)
                                  );
                                }}
                                className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-amber-300 border border-slate-700 text-[11px] font-medium"
                              >
                                ✕ Bỏ chọn tất cả
                              </button>
                            </div>
                          )}
                        </div>

                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-56 overflow-y-auto pr-1">
                          {filteredAccounts.map((acc) => {
                            const isChecked = !excludedLowerSet.has(
                              acc.key.toLowerCase()
                            );
                            const domNames = acc.domains
                              .map((d) => d.domain)
                              .join(', ');
                            return (
                              <label
                                key={acc.key}
                                className={`flex items-start gap-2.5 p-2.5 rounded-lg border cursor-pointer transition-colors ${
                                  isChecked
                                    ? 'bg-slate-900/90 border-emerald-500/35 text-white'
                                    : 'bg-slate-900/30 border-slate-800 text-slate-500'
                                }`}
                              >
                                <input
                                  type="checkbox"
                                  disabled={userRole !== 'ADMIN'}
                                  checked={isChecked}
                                  onChange={() =>
                                    toggleAccountSelection(acc.key)
                                  }
                                  className="mt-0.5 shrink-0"
                                />
                                <div className="min-w-0 flex-1 space-y-0.5">
                                  <div className="flex items-center justify-between gap-1.5">
                                    <span className="font-mono font-bold text-cyan-300 truncate">
                                      {acc.label}
                                    </span>
                                    <span className="text-[10px] text-slate-400 shrink-0">
                                      {acc.domains.length} web •{' '}
                                      {acc.databasesCount} DB
                                    </span>
                                  </div>
                                  <div
                                    className="text-[11px] text-slate-400 truncate"
                                    title={domNames}
                                  >
                                    {domNames}
                                  </div>
                                </div>
                              </label>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    <div>
                      <div className="font-semibold text-slate-200 mb-2">
                        Danh sách Website, Subdomain &amp; Database (MySQL /
                        PostgreSQL) tự động phát hiện ({allDiscovered.length}{' '}
                        websites —{' '}
                        {allDiscovered.filter((d) => d.isSubdomain).length}{' '}
                        subdomains):
                      </div>
                      <div className="border border-slate-800 rounded-xl overflow-hidden max-h-72 overflow-y-auto">
                        {/* Mobile Domain Card List (< sm) */}
                        <div className="sm:hidden divide-y divide-slate-800">
                          {allDiscovered.map((d) => {
                            const skipped = isDomainExcludedByUserFilter(
                              d,
                              excludedUsersDraft
                            );
                            return (
                              <div
                                key={d.domain}
                                className={`p-3.5 space-y-2 ${
                                  skipped
                                    ? 'bg-slate-950/20 opacity-50'
                                    : 'bg-slate-950/40'
                                }`}
                              >
                                <div className="flex items-start justify-between gap-2">
                                  <div className="font-semibold text-white flex flex-wrap items-center gap-1.5 min-w-0">
                                    <span className="break-all">{d.domain}</span>
                                    {d.isSubdomain && (
                                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-violet-500/20 text-violet-300 border border-violet-500/30 font-medium shrink-0">
                                        SUB
                                      </span>
                                    )}
                                    {skipped && (
                                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30">
                                        Đã bỏ chọn
                                      </span>
                                    )}
                                  </div>
                                  <span className="font-mono text-[11px] text-cyan-300 px-2 py-0.5 rounded bg-slate-900 border border-slate-800 shrink-0">
                                    {d.systemUser}
                                  </span>
                                </div>

                                <div className="text-[11px] font-mono text-slate-400 break-all">
                                  {d.webroot}
                                </div>

                                <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                                  {d.databases.length === 0 ? (
                                    <span className="text-[11px] text-slate-500">
                                      Không dùng Database
                                    </span>
                                  ) : (
                                    d.databases.map((db) => {
                                      const isPg = db.engine === 'POSTGRESQL';
                                      return (
                                        <span
                                          key={db.name}
                                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/25 text-emerald-300 font-mono text-[11px] break-all"
                                        >
                                          <span>{db.name}</span>
                                          <span
                                            className={`px-1 py-0.5 rounded text-[9px] font-sans font-semibold shrink-0 border ${
                                              isPg
                                                ? 'bg-violet-500/20 text-violet-300 border-violet-500/35'
                                                : 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30'
                                            }`}
                                          >
                                            {isPg ? 'PostgreSQL' : 'MySQL'}
                                          </span>
                                        </span>
                                      );
                                    })
                                  )}
                                </div>
                              </div>
                            );
                          })}
                        </div>

                        {/* Tablet/Desktop Table (>= sm) */}
                        <div className="hidden sm:block overflow-x-auto">
                          <table className="w-full min-w-[600px] text-left text-xs">
                            <thead className="bg-slate-950 text-slate-400">
                              <tr>
                                <th className="p-2.5">Domain / Subdomain</th>
                                <th className="p-2.5">System User</th>
                                <th className="p-2.5">Đường dẫn gốc trên VPS</th>
                                <th className="p-2.5">
                                  Databases (MySQL / PostgreSQL)
                                </th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-800">
                              {allDiscovered.map((d) => {
                                const skipped = isDomainExcludedByUserFilter(
                                  d,
                                  excludedUsersDraft
                                );
                                return (
                                  <tr
                                    key={d.domain}
                                    className={skipped ? 'opacity-45' : ''}
                                  >
                                    <td className="p-2.5 font-semibold text-white">
                                      <div className="flex items-center gap-1.5 flex-wrap">
                                        <span>{d.domain}</span>
                                        {d.isSubdomain && (
                                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-violet-500/20 text-violet-300 border border-violet-500/30 font-medium">
                                            SUB
                                          </span>
                                        )}
                                        {skipped && (
                                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30 font-normal">
                                            Bỏ qua
                                          </span>
                                        )}
                                      </div>
                                    </td>
                                    <td className="p-2.5 font-mono text-cyan-300">
                                      {d.systemUser}
                                    </td>
                                    <td className="p-2.5 font-mono text-slate-400">
                                      {d.webroot}
                                    </td>
                                    <td className="p-2.5 font-mono">
                                      {d.databases.length === 0 ? (
                                        <span className="text-slate-500">—</span>
                                      ) : (
                                        <div className="flex flex-wrap items-center gap-1.5">
                                          {d.databases.map((db) => {
                                            const isPg =
                                              db.engine === 'POSTGRESQL';
                                            return (
                                              <span
                                                key={db.name}
                                                className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-emerald-300 text-[11px]"
                                              >
                                                <span>{db.name}</span>
                                                <span
                                                  className={`px-1 py-0.5 rounded text-[9px] font-sans font-semibold border ${
                                                    isPg
                                                      ? 'bg-violet-500/20 text-violet-300 border-violet-500/35'
                                                      : 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30'
                                                  }`}
                                                >
                                                  {isPg ? 'PostgreSQL' : 'MySQL'}
                                                </span>
                                              </span>
                                            );
                                          })}
                                        </div>
                                      )}
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="p-4 rounded-xl bg-rose-500/15 border border-rose-500/30 text-xs text-rose-200 break-words">
                    ❌ Kết nối thất bại: {testResult?.error}
                  </div>
                )}
              </div>
            </div>
          );
        })()}
    </div>
  );
}

