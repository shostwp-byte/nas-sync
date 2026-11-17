import { NextRequest, NextResponse } from 'next/server';
import { safeErrorJson } from '@/lib/api-error';
import { recordAuditLog } from '@/lib/audit';
import { requireRole } from '@/lib/auth';
import { getDb } from '@/lib/db';
import type { ServerGroupColor } from '@/types';

const ALLOWED_COLORS = new Set<ServerGroupColor>([
  'blue',
  'emerald',
  'amber',
  'violet',
  'cyan',
  'rose',
]);

function normalizeGroupColor(raw: unknown): ServerGroupColor {
  const val = String(raw || 'blue').trim().toLowerCase() as ServerGroupColor;
  return ALLOWED_COLORS.has(val) ? val : 'blue';
}

function validateGroupName(raw: unknown): { ok: true; name: string } | { ok: false; error: string } {
  const name = String(raw || '').trim();
  if (!name) {
    return { ok: false, error: 'Tên nhóm máy chủ không được để trống.' };
  }
  if (name.length > 64 || /[\r\n\0]/.test(name)) {
    return {
      ok: false,
      error: 'Tên nhóm máy chủ tối đa 64 ký tự và không chứa ký tự điều khiển.',
    };
  }
  return { ok: true, name };
}

export async function GET() {
  try {
    const guard = await requireRole(['ADMIN', 'OPERATOR', 'VIEWER']);
    if (!guard.ok) return guard.response;

    const db = getDb();
    db.prepare(
      `INSERT OR IGNORE INTO server_groups (name, color)
       SELECT DISTINCT TRIM(group_name), 'blue'
       FROM servers
       WHERE TRIM(IFNULL(group_name, '')) <> ''`
    ).run();

    const groups = db
      .prepare(
        `SELECT
           g.*,
           (SELECT COUNT(*) FROM servers s WHERE s.group_name = g.name) AS servers_count
         FROM server_groups g
         ORDER BY g.sort_order ASC, g.name ASC`
      )
      .all();

    return NextResponse.json({ groups });
  } catch (err) {
    return safeErrorJson(err, 'Không thể tải danh sách nhóm máy chủ.');
  }
}

export async function POST(req: NextRequest) {
  try {
    const guard = await requireRole(['ADMIN']);
    if (!guard.ok) return guard.response;

    const body = await req.json();
    const check = validateGroupName(body.name);
    if (!check.ok) {
      return NextResponse.json({ error: check.error }, { status: 400 });
    }

    const color = normalizeGroupColor(body.color);
    const description = String(body.description || '').trim().slice(0, 250);
    const sortOrder = Number.isFinite(Number(body.sort_order))
      ? Number(body.sort_order)
      : 0;

    const db = getDb();
    const existing = db
      .prepare('SELECT id FROM server_groups WHERE LOWER(name) = LOWER(?)')
      .get(check.name);
    if (existing) {
      return NextResponse.json(
        { error: `Nhóm máy chủ "${check.name}" đã tồn tại.` },
        { status: 409 }
      );
    }

    const res = db
      .prepare(
        `INSERT INTO server_groups (name, color, description, sort_order)
         VALUES (?, ?, ?, ?)`
      )
      .run(check.name, color, description, sortOrder);

    recordAuditLog({
      session: guard.session,
      action: 'SERVER_GROUP_CREATE',
      resourceType: 'SERVER',
      resourceId: String(res.lastInsertRowid),
      detail: `Tạo nhóm máy chủ "${check.name}" (${color})`,
      req,
    });

    return NextResponse.json({
      ok: true,
      groupId: Number(res.lastInsertRowid),
    });
  } catch (err) {
    return safeErrorJson(err, 'Không thể tạo nhóm máy chủ mới.');
  }
}

export async function PATCH(req: NextRequest) {
  try {
    const guard = await requireRole(['ADMIN']);
    if (!guard.ok) return guard.response;

    const body = await req.json();
    const groupId = Number(body.id);
    if (!groupId) {
      return NextResponse.json(
        { error: 'Thiếu ID nhóm máy chủ cần cập nhật.' },
        { status: 400 }
      );
    }

    const db = getDb();
    const curr = db
      .prepare('SELECT * FROM server_groups WHERE id = ?')
      .get(groupId);
    if (!curr) {
      return NextResponse.json(
        { error: 'Không tìm thấy nhóm máy chủ.' },
        { status: 404 }
      );
    }

    const check = validateGroupName(body.name ?? curr.name);
    if (!check.ok) {
      return NextResponse.json({ error: check.error }, { status: 400 });
    }

    const oldName = String(curr.name);
    const newName = check.name;
    if (oldName.toLowerCase() !== newName.toLowerCase()) {
      const dup = db
        .prepare(
          'SELECT id FROM server_groups WHERE LOWER(name) = LOWER(?) AND id != ?'
        )
        .get(newName, groupId);
      if (dup) {
        return NextResponse.json(
          { error: `Tên nhóm "${newName}" đã tồn tại.` },
          { status: 409 }
        );
      }
    }

    const color = normalizeGroupColor(body.color ?? curr.color);
    const description = String(
      body.description !== undefined ? body.description : curr.description || ''
    )
      .trim()
      .slice(0, 250);
    const sortOrder = Number.isFinite(Number(body.sort_order))
      ? Number(body.sort_order)
      : Number(curr.sort_order || 0);

    db.prepare(
      `UPDATE server_groups
       SET name = ?, color = ?, description = ?, sort_order = ?
       WHERE id = ?`
    ).run(newName, color, description, sortOrder, groupId);

    if (oldName !== newName) {
      db.prepare('UPDATE servers SET group_name = ? WHERE group_name = ?').run(
        newName,
        oldName
      );
    }

    recordAuditLog({
      session: guard.session,
      action: 'SERVER_GROUP_UPDATE',
      resourceType: 'SERVER',
      resourceId: String(groupId),
      detail:
        oldName !== newName
          ? `Đổi tên nhóm máy chủ "${oldName}" ➔ "${newName}" (${color})`
          : `Cập nhật nhóm máy chủ "${newName}" (${color})`,
      req,
    });

    return NextResponse.json({ ok: true });
  } catch (err) {
    return safeErrorJson(err, 'Không thể cập nhật nhóm máy chủ.');
  }
}

export async function DELETE(req: NextRequest) {
  try {
    const guard = await requireRole(['ADMIN']);
    if (!guard.ok) return guard.response;

    const queryId = req.nextUrl.searchParams.get('id');
    let groupId = queryId ? Number(queryId) : 0;
    if (!groupId) {
      const body = await req.json().catch(() => ({}));
      groupId = Number(body.id || 0);
    }
    if (!groupId) {
      return NextResponse.json(
        { error: 'Thiếu ID nhóm máy chủ cần xóa.' },
        { status: 400 }
      );
    }

    const db = getDb();
    const curr = db
      .prepare('SELECT * FROM server_groups WHERE id = ?')
      .get(groupId);
    if (!curr) {
      return NextResponse.json(
        { error: 'Không tìm thấy nhóm máy chủ.' },
        { status: 404 }
      );
    }

    const groupName = String(curr.name);
    db.prepare("UPDATE servers SET group_name = '' WHERE group_name = ?").run(
      groupName
    );
    db.prepare('DELETE FROM server_groups WHERE id = ?').run(groupId);

    recordAuditLog({
      session: guard.session,
      action: 'SERVER_GROUP_DELETE',
      resourceType: 'SERVER',
      resourceId: String(groupId),
      detail: `Xóa nhóm máy chủ "${groupName}" (các máy chủ trong nhóm được chuyển về Chưa phân nhóm)`,
      req,
    });

    return NextResponse.json({ ok: true });
  } catch (err) {
    return safeErrorJson(err, 'Không thể xóa nhóm máy chủ.');
  }
}
