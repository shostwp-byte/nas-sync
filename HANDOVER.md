# BIÊN BẢN BÀN GIAO KỸ THUẬT & VẬN HÀNH DỰ ÁN NAS-SYNC (`v1.7.3`)

- **Tên dự án**: **NAS-Sync** — Hệ thống Sao lưu Tập trung (Agentless Pull) & Di chuyển Chéo Đa Bảng Điều Khiển (Cross-Panel Migration) trên hạ tầng Multi-NAS & Linux Storage.
- **Phiên bản bàn giao hiện tại**: `v1.7.3`
- **Kho mã nguồn chính thức (GitHub)**: https://github.com/shostwp-byte/nas-sync
- **Container Registry (GHCR)**: `ghcr.io/shostwp-byte/nas-sync:latest` / `ghcr.io/shostwp-byte/nas-sync:1.7.3`
- **Giấy phép**: MIT License (Open Source, kiến trúc trung lập đa hãng NAS — Multi-NAS Vendor-Neutral).

---

## 1. Tổng quan Kiến trúc & Công nghệ

### 1.1. Ngăn xếp Công nghệ (Tech Stack)
| Tầng | Công nghệ sử dụng | Vai trò chính |
| :--- | :--- | :--- |
| **Runtime & Web Server** | Node.js 22 LTS + Custom HTTP/Socket.IO Server (`server.ts`) | Khởi chạy đồng thời Next.js 15 App Router, Socket.IO Realtime Server, BullMQ Worker và Cron Scheduler trong một tiến trình hợp nhất. |
| **Frontend NOC UI** | Next.js 15 (React 19, TypeScript, Tailwind CSS 4, Lucide Icons) | Giao diện điều hành NOC Dark-mode, PWA Mobile-ready, cập nhật tiến trình và luồng log trực tiếp qua WebSocket. |
| **Cơ sở dữ liệu nội bộ** | SQLite (`better-sqlite3`, chế độ WAL) (`src/lib/db.ts`) | Lưu cấu hình máy chủ VPS, phân vùng lưu trữ, lịch sử Job, danh mục Website/DB từng Snapshot, nhật ký kiểm toán và tài khoản RBAC. |
| **Hàng đợi & Lập lịch** | BullMQ + Redis 7 Alpine + `node-cron` (`src/lib/engine/queue.ts`, `scheduler.ts`) | Điều phối hàng đợi sao lưu/khôi phục song song, tự động Resume khi đứt mạng và dọn rác theo chính sách GFS. |
| **Lõi truyền tải & Nén** | OpenSSH (`ssh`, `ssh-keygen`), `rsync` (`--link-dest`), `zstd` | Kéo dữ liệu (Agentless Pull) hoàn toàn từ phía NAS, nén luồng SQL trực tiếp qua đường ống SSH không tạo file tạm trên VPS. |
| **Kiểm định & Bảo mật** | MariaDB Sandbox Sidecar, AES-256-GCM, scrypt, TOTP 2FA, Ed25519 | Tự động nạp kiểm định file SQL sau sao lưu; mã hóa kho khóa SSH và bản sao lưu Offsite 3-2-1; ký số gói cập nhật. |

### 1.2. Sơ đồ Kiến trúc Luồng Dữ liệu

```mermaid
flowchart TD
    subgraph VPS["Cụm Máy chủ VPS (Không cài Agent)"]
        P1["DirectAdmin / cPanel / Plesk"]
        P2["aaPanel / CyberPanel / HestiaCP / CloudPanel"]
        FS["Webroot + Mail + Cron + Vhost"]
        DB["MySQL / MariaDB / PostgreSQL"]
    end

    subgraph NAS["Thiết bị NAS / Linux Storage Server (Docker Compose)"]
        UI["Next.js 15 NOC UI + Socket.IO"]
        API["REST API + RBAC + 2FA TOTP"]
        Q["BullMQ Queue + Redis 7"]
        BW["Backup Worker & Restore Worker"]
        SB["MariaDB 11 Sandbox Sidecar"]
        SQLITE[("SQLite WAL (nas-sync.db)")]
        VOL[("Multi-Volume Storage (/mnt/nas_vol1, /mnt/nas_vol2)")]
        WORM["OS-Level WORM Snapshot (Btrfs WebAPI / TrueNAS ZFS / Webhook)"]
    end

    subgraph CLOUD["Đám mây Offsite 3-2-1"]
        S3["AWS S3 / Backblaze B2 / Cloudflare R2 / Wasabi / SFTP"]
    end

    UI <--> API
    API <--> SQLITE
    API --> Q
    Q --> BW
    BW -- "1. SSH TOFU + Auto-Discovery" --> P1 & P2
    BW -- "2. Rsync Incremental (--link-dest)" --> FS
    BW -- "3. SSH Pipe Stream (.sql.zst / .pgdump.zst)" --> DB
    BW --> VOL
    BW -- "4. Nạp kiểm định SQL cô lập" --> SB
    BW -- "5. Khóa bất biến chống Ransomware" --> WORM
    BW -- "6. Mã hóa NASSYNC2 (AES-256-GCM)" --> S3
```

---

## 2. Bản đồ Cấu trúc Mã nguồn (Module Map)

### 2.1. Khởi tạo Hệ thống, Bảo mật & Cơ sở dữ liệu
- `server.ts`: Điểm khởi chạy chính (`tsx server.ts`), gắn Socket.IO xác thực phiên, khởi tạo BullMQ Worker, Cron Scheduler và quét dọn thư mục `.in_progress_*` mồ côi khi khởi động.
- `src/lib/db.ts`: Khởi tạo schema SQLite, tự động chạy migration không mất dữ liệu cho các phiên bản cũ, quản lý bảng `servers`, `storage_volumes`, `backup_jobs`, `backup_items`, `schedules`, `system_alerts`, `users`, `audit_logs`, `settings`.
- `src/lib/crypto.ts`: Mã hóa khóa SSH và thông tin nhạy cảm bằng `AES-256-GCM` kết hợp dẫn xuất khóa `HKDF-SHA256` từ `NAS_SYNC_MASTER_KEY` (hoặc tệp `.master_key`).
- `src/lib/auth.ts` & `src/middleware.ts`: Xác thực phiên HMAC-SHA256, phân quyền 3 cấp (`ADMIN`, `OPERATOR`, `VIEWER`), bảo vệ CSRF Origin/Host, chống vét cạn mật khẩu (Login Rate Limiter) và xác thực 2 lớp TOTP (`RFC 6238`).
- `src/lib/ssh.ts`: Thực thi SSH an toàn với cơ chế ghim khóa định danh máy chủ **SSH TOFU (Trust On First Use)** lưu trong `known_hosts` riêng, bọc tiến trình bằng `nice -n 19 ionice -c 3` (Zero-Impact), và phân loại chính xác mã lỗi mạng (`exit code 255`) để quyết định Auto-Resume.

### 2.2. Lõi Engine Sao lưu, Khôi phục & Đa Panel (`src/lib/engine/`)
- **Bộ chuyển đổi 8 Hosting Control Panel (`src/lib/engine/adapters/`)**:
  - `base.ts`: Giao diện chuẩn `PanelAdapter`, hàm kiểm tra đường dẫn thực tế chống tấn công Symlink/TOCTOU (`verifyRemoteWebrootSafety`), tạo câu lệnh `--rsync-path` ghim inode (`buildJailedRsyncPath`).
  - `directadmin.ts`, `cpanel.ts`, `plesk.ts`, `aapanel.ts`, `cyberpanel.ts`, `hestiacp.ts`, `cloudpanel.ts`, `spanel.ts`: Tự động khám phá Domain, Subdomain, System User, Webroot và danh sách Database mà không cần nhập thủ công.
- **Tiến trình Sao lưu (`backup-worker.ts`)**:
  - Điều phối chu trình: Kiểm tra SSH TOFU ➔ Chọn Volume lưu trữ ➔ Quét Domain/DB ➔ Kéo mã nguồn qua `rsync-runner.ts` (`--link-dest`) ➔ Đọc bổ sung `wp-config.php`/`.env` để lấy chính xác `DB_USER` và DB chưa có tiền tố ➔ Stream MySQL qua `mysql-streamer.ts` / PostgreSQL qua `postgres-streamer.ts` ➔ Sao lưu mở rộng (Mail/Cron/Vhost) qua `extended-hosting-backup.ts` ➔ Atomic Commit thư mục Snapshot ➔ Kiểm định SQL Sandbox qua `sandbox-verifier.ts` ➔ Khóa WORM qua `worm-snapshot.ts` ➔ Đẩy Offsite Cloud qua `offsite-cloud.ts`.
- **Tiến trình Khôi phục 1-Click & Di chuyển Chéo (`restore-worker.ts` & `config-rewriter.ts`)**:
  - Hỗ trợ 3 chế độ: `FULL`, `FILES_ONLY`, `DB_ONLY` (cùng máy chủ hoặc di chuyển chéo giữa 2 Hosting Panel khác nhau).
  - Tự động đọc `wp-config.php`, `.env`, `configuration.php`, `config.php`, `app/etc/env.php` để trích xuất `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`.
  - Tự động khởi tạo Database đích, tạo/cập nhật MySQL User kèm mật khẩu (mã hóa Hex `UNHEX` an toàn), cấp quyền `ALL PRIVILEGES`, đăng ký ánh xạ vào Hosting Panel đích (`cPanel`, `DirectAdmin`, `aaPanel`, `CyberPanel`), và tự động sửa lại `DB_NAME` / đường dẫn vật lý trong file cấu hình (kèm bản lưu `.nas-sync.bak`).
- **Quản trị Phân vùng, GFS & Cảnh báo**:
  - `volume-manager.ts`: Quản lý đa phân vùng (`/mnt/nas_vol1`, `/mnt/nas_vol2`...), tự động chuyển đổi (Auto-Switchover) và chạy **Local Seeding** khi phân vùng hiện tại đầy để giữ nguyên chuỗi Hard-link Incremental.
  - `gfs-pruner.ts`: Xoay vòng bản sao lưu theo lịch **GFS (Daily / Weekly / Monthly / Yearly)**, tôn trọng cờ khóa `is_pinned` và cơ chế ghim đọc `snapshot-pins.ts`.
  - `anomaly-detector.ts` & `morning-digest.ts`: Phát hiện biến động dung lượng/số file bất thường (nghi vấn mã độc/ransomware) và gửi báo cáo tổng hợp mỗi sáng qua Telegram / Discord / Slack / Email SMTP (`src/lib/notifications.ts`).

### 2.3. Giao diện Điều hành & API (`src/app/`)
- `src/app/page.tsx`: Trang Tổng quan NOC (biểu đồ xu hướng 30 ngày, Top 10 Website lớn nhất, trạng thái Multi-Volume, kích hoạt sao lưu 1-Click, thanh tiến trình WebSocket và Live Worker Terminal Log).
- `src/app/servers/page.tsx`: Quản lý máy chủ VPS, kiểm tra kết nối SSH, xác minh khóa SSH TOFU và cấu hình giới hạn băng thông/thư mục loại trừ.
- `src/app/volumes/page.tsx`: Quản lý các phân vùng lưu trữ NAS, kiểm tra tương thích Hard-link POSIX và cấu hình khóa bất biến WORM.
- `src/app/jobs/page.tsx`: Quản lý tiến trình & lịch sử sao lưu/khôi phục, xem chi tiết domain trong từng Snapshot, tải gói `.tar.gz`, kiểm thử SQL Sandbox và đẩy Offsite 3-2-1.
- `src/app/restore/page.tsx`: Giao diện Khôi phục 1-Click & Di chuyển Chéo (Cross-Panel Migration).
- `src/app/explorer/page.tsx`: Trình duyệt cây thư mục trong Snapshot, tải từng file/thư mục và so sánh khác biệt mã nguồn (Visual Diff Viewer) giữa 2 thời điểm.
- `src/app/schedules/page.tsx`, `src/app/alerts/page.tsx`, `src/app/settings/page.tsx`: Lập lịch Cron & GFS, nhật ký cảnh báo, cấu hình thông báo/Offsite Cloud/WORM/RBAC/2FA và **Cập nhật Hệ thống 1-Click**.

---

## 3. Nhật ký Các Hạng mục Đã Xử lý Gần nhất (Phiên bản `v1.7.3`)

| Commit | Hạng mục xử lý | Tệp thay đổi chính |
| :--- | :--- | :--- |
| `55f8d75` | **Tối ưu khung Live Worker Terminal Log trên Dashboard**: Gỡ bỏ `flex-1` gây giãn chiều cao vô hạn theo số dòng log, cố định khung cuộn `h-44/h-48`, tự động cuộn xuống dòng mới nhất và thêm nút **Mở rộng / Thu gọn**. | `src/app/page.tsx` |
| `06247ae` | **Sửa lỗi thoát ký tự `\n` trong script Python aaPanel**: Thoát đúng `\\n` trong template literal của `discoverDomains` và truyền mật khẩu DB qua mã Hex khi đăng ký DB vào aaPanel. | `src/lib/engine/adapters/aapanel.ts`, `src/lib/engine/restore-worker.ts` |
| `6387951` | **Tự động đọc `wp-config.php` để tạo MySQL User & Mapping quyền DB khi Restore**: Trích xuất `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST` từ cấu hình web, tự động chạy `CREATE USER` / `ALTER USER` / `GRANT ALL PRIVILEGES`, đăng ký vào Panel (`cPanel`, `DirectAdmin`, `aaPanel`, `CyberPanel`) và đồng bộ lúc Backup. | `src/lib/engine/config-rewriter.ts`, `src/lib/engine/restore-worker.ts`, `src/lib/engine/backup-worker.ts` |
| `2f80bdf` | **Sửa lỗi tiến trình Restore dừng ở 96% trên lưới Jobs**: Bổ sung `resolveRealtimeJobView` để trạng thái `COMPLETED (100%)` từ DB luôn thắng dữ liệu `progressMap` cũ ở mốc 96%, phát sự kiện Socket.IO hoàn tất 100% và hiển thị thẻ kết quả khôi phục kèm nút **Mở Web**. | `src/lib/format.ts`, `src/lib/engine/restore-worker.ts`, `src/app/jobs/page.tsx` |
| `b2322a2` | **Tương thích `rsync 3.5.0` & Phân loại chuẩn lỗi Retry**: Loại bỏ cờ `--no-keep-dirlinks` không hợp lệ trên `rsync 3.5.x` (vì `-a` mặc định đã tắt `-K`) và chỉ tự động thử lại 10 lần đối với lỗi đứt kết nối mạng/SSH (`code 255/12/30/35`), dừng ngay với lỗi cú pháp (`code 1/2`). | `src/lib/engine/rsync-runner.ts`, `src/lib/engine/backup-worker.ts` |
| `cbe91df` | **Khắc phục khóa bất biến OS-Level WORM (`NAS_WEBAPI`)**: Chuyển sang gọi đúng `SYNO.Core.Share.Snapshot` (`version=1`, `method=create`) kèm `snapinfo`, `lock="true"`, `worm_lock="true"`, `worm_lock_day` và header CSRF `X-SYNO-TOKEN` để hoạt động trực tiếp với dịch vụ hệ thống mà không đòi cài gói Replication phụ. | `src/lib/engine/worm-snapshot.ts` |
| `b885608` & `cccf8fe` | **Ổn định trình cập nhật `update.sh` & xác thực chữ ký Ed25519**: Tự động nhận diện tên project Docker Compose đang chạy để tránh xung đột tên container `/nas_sync_redis`; hỗ trợ xác thực chữ ký số Ed25519 đa môi trường (`node`, `openssl`, `docker run node:22-alpine`). | `update.sh`, `src/lib/engine/system-updater.ts` |

---

## 4. Các Quy tắc & Chốt chặn Kỹ thuật Bắt buộc (Dành cho Đội Dev)

1. **Quy tắc Trung lập Thương hiệu (Vendor-Neutral Gate)**:
   - Dự án định vị là giải pháp mã nguồn mở **Multi-NAS** (tương thích mọi thiết bị NAS dùng Linux/Btrfs/ZFS/EXT4 như TrueNAS, QNAP, TerraMaster, Unraid, OMV, Ubuntu/Debian NAS...).
   - **Tuyệt đối không** đưa tên riêng của hãng NAS 8 ký tự (`S-y-n-o-l-o-g-y`) hoặc các tên miền nội bộ riêng vào mã nguồn, giao diện, comment, tài liệu `.md` hay test (ngoại trừ các hằng số kỹ thuật cố định của giao thức WebAPI như `SYNO.API.Auth`, `SYNO.Core.Share.Snapshot`, `SynoToken`).
2. **Quy tắc Bảo mật Thực thi Lệnh từ xa (SSH / Rsync / SQL)**:
   - Mọi tham số truyền qua SSH phải đi qua bộ kiểm tra định danh an toàn (`src/lib/engine/safe-names.ts`: `isSafeDomain`, `isSafeSystemUser`, `isSafeDbName`, `isSafeWebroot`) và bọc bằng `shellSingleQuote`.
   - Khi truyền mật khẩu MySQL qua SSH, luôn sử dụng `remoteAuthPrelude` hoặc mã hóa Hex `UNHEX('...')` kết hợp `PREPARE`/`EXECUTE`, **không bao giờ** truyền mật khẩu dạng plaintext trên dòng lệnh `-p...` hoặc kéo mật khẩu root từ VPS về lưu trong RAM/log của NAS.
   - Khi khôi phục MySQL (`mysql`), cờ `--defaults-extra-file=...` phải luôn đứng **đầu tiên** ngay sau lệnh `mysql` và trước `--binary-mode` (`buildRemoteMysqlRestoreInnerCommand`).
   - Khi đọc/ghi file cấu hình web (`wp-config.php`, `.env`...) trên VPS, bắt buộc hạ quyền từ `root` xuống `siteUser` và kiểm tra từng phân đoạn đường dẫn không chứa Symlink (`config-rewriter.ts`).
3. **Quy tắc Đóng gói & Ký số Ed25519 khi Phát hành**:
   - Mọi bản phát hành (`nas-sync-prebuilt.tar.gz` và `nas-sync-bundle.tar.gz`) đều phải đi kèm chữ ký số `.sig` được ký bằng khóa bí mật Ed25519 (`RELEASE_SIGNING_PRIVATE_KEY_PEM` trên GitHub Actions Secrets), khớp với khóa công khai `RELEASE_SIGNING_PUBLIC_KEY_PEM` trong `update.sh` và `src/lib/engine/release-signing-key.ts`.

---

## 5. Hướng dẫn Môi trường Phát triển, Kiểm thử & Phát hành (SOP)

### 5.1. Chạy Môi trường Dev & Kiểm thử Cục bộ
```bash
# 1. Cài đặt phụ thuộc
npm install

# 2. Chạy kiểm tra chất lượng mã nguồn (ESLint) & kiểu dữ liệu (TypeScript)
npm run lint
npm run typecheck

# 3. Chạy toàn bộ bộ kiểm thử tự động (10/10 test suites)
npx tsx --test tests/v170-multi-nas.test.ts tests/v171-review3-audit.test.ts

# 4. Khởi chạy máy chủ phát triển (tự động tạo dữ liệu Mock nếu chưa cấu hình VPS thật)
npm run dev
```

### 5.2. Quy trình Phát hành Phiên bản Mới (CI/CD GitHub Actions)
Quy trình đóng gói tự động được định nghĩa tại `.github/workflows/release.yml`:
1. Khi đẩy một Git Tag có định dạng `v*` (ví dụ `v1.7.3` hoặc phiên bản tiếp theo):
   ```bash
   git push origin main
   git tag -f v1.7.3
   git push origin -f refs/tags/v1.7.3
   ```
2. GitHub Actions sẽ tự động:
   - Chạy `npm run lint`, `npm run typecheck` và bộ kiểm thử bảo mật.
   - Build ứng dụng Next.js production và tạo 2 gói `nas-sync-prebuilt.tar.gz` + `nas-sync-bundle.tar.gz` cùng bảng băm `SHA256SUMS.txt`.
   - Ký số Ed25519 tạo file `nas-sync-prebuilt.tar.gz.sig` và `nas-sync-bundle.tar.gz.sig` thông qua `scripts/sign-release-bundle.mjs`.
   - Build và đẩy Docker Image đa kiến trúc (`linux/amd64`) lên `ghcr.io/shostwp-byte/nas-sync`.
   - Xuất bản GitHub Release kèm đầy đủ 6 tệp đính kèm (`bundle`, `bundle.sig`, `prebuilt`, `prebuilt.sig`, `SHA256SUMS.txt`, `update.sh`).

### 5.3. Lệnh Cài đặt Mới & Cập nhật trên Thiết bị NAS
- **Cài đặt mới lần đầu**:
  ```bash
  curl -fsSL https://raw.githubusercontent.com/shostwp-byte/nas-sync/main/install.sh -o install.sh
  sudo bash install.sh
  ```
- **Cập nhật phiên bản trên NAS đang vận hành**:
  - Cách 1 (Qua giao diện Web): Vào **Cấu hình & Cập nhật** ➔ Tab **Cập nhật Hệ thống** ➔ Nhấn **Cập nhật Ngay (1-Click)**.
  - Cách 2 (Qua SSH trên NAS):
    ```bash
    cd /volume1/docker/nas-sync && curl -fsSL https://raw.githubusercontent.com/shostwp-byte/nas-sync/main/update.sh -o update.sh && sudo bash update.sh
    ```

---

## 6. Đề xuất Lộ trình Phát triển Tiếp theo (Backlog cho Đội Dev)

1. **Tự động Khởi tạo Website / VirtualHost trên Hosting Panel Đích khi Di chuyển Chéo**:
   - Hiện tại khi Restore đã tự động tạo Database, MySQL User, Password và Mapping quyền vào Panel đích. Bước nâng cấp tiếp theo là gọi CLI/API của từng Panel đích (`uapi` trên cPanel, `/usr/local/directadmin/directadmin` API trên DirectAdmin, SQLite/API trên aaPanel, `v-add-web-domain` trên HestiaCP) để tự động tạo luôn User hệ thống và Domain/VirtualHost nếu trên VPS đích chưa được tạo sẵn.
2. **Khôi phục Mở rộng 1-Click cho Hòm thư (Mailboxes), Cronjobs & SSL/Vhost**:
   - Dữ liệu Mailboxes, Cronjobs và Vhost/SSL đã được sao lưu về thư mục `_server_extras/` trong Snapshot (`extended-hosting-backup.ts`). Đội Dev có thể bổ sung thêm tùy chọn khôi phục tự động các thành phần này trên giao diện `/restore`.
3. **Trình Khôi phục Từ Đám mây Offsite 3-2-1 (Cloud-to-NAS Pull Restore)**:
   - Bổ sung giao diện tải ngược và giải mã gói `.nassync.enc` (`NASSYNC2` AES-256-GCM) trực tiếp từ AWS S3 / Backblaze B2 / Cloudflare R2 / SFTP về lại NAS trong kịch bản thảm họa phần cứng NAS cục bộ.
