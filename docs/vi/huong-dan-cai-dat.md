# Hướng dẫn cài đặt Artexx (ScopeWeaver) bằng tiếng Việt

Artexx là bản tùy biến của [ScopeWeaver](https://github.com/cskwork/scopeweaver): hệ thống kiểm thử
xâm nhập tự động nhiều agent dùng LLM (backend Go + frontend Next.js). Tài liệu này hướng dẫn cài đặt
trên Linux, macOS và Windows.

> **Cấp phép.** Đây là công cụ kiểm thử bảo mật. Chỉ dùng trên hệ thống bạn sở hữu hoặc được ủy quyền
> kiểm thử bằng văn bản. Agent chạy lệnh shell thật, nên hãy chạy trong Docker hoặc máy ảo riêng.

> **Ngôn ngữ giao diện.** Giao diện và script hiện hỗ trợ `en`, `ko`, `zh-Hans`, `zh-Hant`, `ja`, `es`,
> chưa có tiếng Việt. Tài liệu này chỉ là bản hướng dẫn cài đặt tiếng Việt; giao diện mặc định là tiếng Anh.

---

## 1. Yêu cầu

| Thành phần | Bắt buộc | Ghi chú |
| --- | --- | --- |
| PostgreSQL 16 | Có | Cách Docker tự tạo sẵn. Mỗi database chỉ chạy **một** server Artexx. |
| Một nguồn LLM | Có (để chạy quét) | API key Anthropic/OpenAI, Ollama chạy local, hoặc gói Claude (Claude Code). Có thể cấu hình sau trong giao diện. |
| Docker + Docker Compose | Nếu cài bằng Docker | `install.sh` có thể tự cài Docker trên Linux. |
| Go ≥ 1.26.12 | Nếu build từ mã nguồn | https://go.dev/dl/ |
| Node.js 22 + npm | Nếu build từ mã nguồn | Dùng để build giao diện web nhúng vào binary. |
| `jadx`, `apktool`, `ilspycmd` | Không | Chỉ cần cho chức năng **Săn 0-day** khi tải lên APK/JAR/.NET để dịch ngược. |

Cổng mặc định: `8787` (giao diện + API) và `8788` (proxy bắt traffic). Mặc định server chỉ nghe ở
`127.0.0.1`, tức là chỉ truy cập được từ chính máy đó (xem mục 3 và 4 để mở cho máy khác).

---

## 2. Cách 1: script cài đặt một bước (khuyên dùng)

```bash
git clone https://github.com/daoanh123/artexx.git
cd artexx
./install.sh
```

Script kiểm tra Docker rồi hỏi bạn chọn:

- **1) Cài toàn bộ bằng Docker**: nhập mật khẩu Postgres (Enter để sinh ngẫu nhiên), nhập
  `ANTHROPIC_API_KEY` nếu có (có thể bỏ trống), script tạo `.env` rồi chạy `docker compose up -d`.
- **2) Chạy local (go build)**: chọn database (kết nối Postgres có sẵn, hoặc để script bật một
  container Postgres), script tạo `config.json`, build giao diện, biên dịch một binary duy nhất rồi khởi động.

Nếu máy đang chạy Ollama ở `127.0.0.1:11434`, script sẽ hỏi có dùng nó không (script không tự tải model).

Khi chạy xong, mở **http://localhost:8787**. Lần đầu truy cập sẽ vào trang `/setup` để đặt mật khẩu quản trị.

---

## 3. Cách 2: Docker Compose thủ công

```bash
git clone https://github.com/daoanh123/artexx.git
cd artexx
cp .env.example .env
```

Sửa `.env`, tối thiểu:

```ini
POSTGRES_PASSWORD=mat-khau-manh-cua-ban
ANTHROPIC_API_KEY=          # tùy chọn, có thể nhập sau trong giao diện
OPENAI_API_KEY=             # tùy chọn
```

Rồi build và chạy:

```bash
docker compose up -d --build
docker compose logs -f scopeweaver    # xem log
```

Mở **http://localhost:8787**. Thư mục `./data` (khóa JWT, dữ liệu) và `./skills` được mount ra ngoài
nên không mất khi tạo lại container; dữ liệu Postgres nằm trong volume `pgdata`.

Muốn chạy kèm Ollama trong Docker:

```bash
docker compose --profile local-llm up -d
```

Khi đó base URL của Ollama trong giao diện là `http://ollama:11434`. Nếu Ollama chạy trên máy chủ
(ngoài Docker) thì dùng `http://host.docker.internal:11434`.

**Truy cập từ máy khác:** compose mặc định chỉ mở cổng ở `127.0.0.1:8787`. Muốn vào từ máy khác trong
mạng, thêm vào `.env` rồi chạy lại `docker compose up -d`:

```ini
SCOPEWEAVER_BIND=0.0.0.0
```

Nếu máy có IP công khai, nên giữ mặc định và đặt sau reverse proxy có HTTPS (xem mục 7).

**Quyền file:** container chạy bằng user không phải root (uid mặc định `10001`). Để file trong `./data`
và `./skills` thuộc về user của bạn, đặt trong `.env`:

```ini
SCOPEWEAVER_UID=1000     # kết quả của: id -u
SCOPEWEAVER_GID=1000     # kết quả của: id -g
```

Không được đặt `SCOPEWEAVER_UID=0` (container sẽ từ chối chạy bằng root).

---

## 4. Cách 3: build từ mã nguồn (Linux/macOS)

Cần Go ≥ 1.26.12 và Node.js 22.

```bash
git clone https://github.com/daoanh123/artexx.git
cd artexx

# 1) Build giao diện thành file tĩnh
cd web && npm ci && npm run build:static && cd ..

# 2) Chép vào thư mục nhúng
mkdir -p server/webui/dist
cp -R web/out/. server/webui/dist/

# 3) Biên dịch (tag embedui để nhúng giao diện vào binary)
CGO_ENABLED=0 go build -tags embedui -o scopeweaver ./cmd/scopeweaver

# 4) Cấu hình database rồi chạy
cp config.example.json config.json   # sửa phần "database"
./start.sh                            # → http://localhost:8787
```

Phần database trong `config.json`:

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "mat-khau",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

Hoặc dùng biến môi trường thay cho file:
`SCOPEWEAVER_PG_DSN=postgres://artex:mat-khau@127.0.0.1:5432/artex?sslmode=disable`.

Chưa có Postgres? Bật nhanh bằng Docker:

```bash
docker run -d --name scopeweaver-pg -p 127.0.0.1:5432:5432 \
  -e POSTGRES_USER=artex -e POSTGRES_PASSWORD=mat-khau -e POSTGRES_DB=artex \
  -v scopeweaver-pg:/var/lib/postgresql/data postgres:16-alpine
```

> Luôn khởi động bằng `./start.sh` (Windows: `start.bat`), không chạy trực tiếp `./scopeweaver`.
> `start.sh` là trình giám sát: tự khởi động lại khi lỗi và cần thiết cho cập nhật trong ứng dụng.
> Chạy nền: `nohup ./start.sh > scopeweaver.log 2>&1 &`

Binary mặc định chỉ nghe ở `127.0.0.1:8787`. Muốn truy cập từ máy khác: `./start.sh -addr :8787`
(nên kèm firewall hoặc reverse proxy HTTPS).

Muốn đóng gói cho nhiều nền tảng (Linux/macOS/Windows), dùng `./build.sh --release`, file zip nằm trong `dist/`.

---

## 5. Windows

Có hai lựa chọn:

- **Dễ nhất:** cài [Docker Desktop](https://www.docker.com/products/docker-desktop/), rồi làm theo
  **Cách 2** trong PowerShell (dùng `copy .env.example .env` thay cho `cp`).
- **Chạy binary:** build bản Windows từ máy Linux/macOS bằng
  `SCOPEWEAVER_TARGETS=windows/amd64 ./build.sh --release`, giải nén file zip trên Windows.

Với cách chạy binary, gói zip **không kèm PostgreSQL**:

1. Cài PostgreSQL bằng [bộ cài chính thức cho Windows](https://www.postgresql.org/download/windows/).
2. Kiểm tra kết nối (thay cổng nếu bạn không dùng 5432):
   ```powershell
   Test-NetConnection 127.0.0.1 -Port 5432
   psql -h 127.0.0.1 -p 5432 -U artex -d artex -W -c "SELECT current_database();"
   ```
3. Tạo `config.json` nếu chưa có rồi sửa phần database:
   ```powershell
   if (!(Test-Path .\config.json)) { Copy-Item .\config.example.json .\config.json }
   ```
4. Nếu `skill_dir` trong config là đường dẫn Unix (ví dụ `/opt/scopeweaver/skills`), đặt thành `""`
   để dùng thư mục `skills\` cạnh file chạy.
5. Chạy `.\start.bat`, đợi đến khi `http://localhost:8787/api/health` phản hồi.

Nếu `start.bat` liên tục khởi động lại với lỗi `connection refused`, nghĩa là không kết nối được
Postgres: kiểm tra lại dịch vụ PostgreSQL, cổng và thông tin trong `config.json`.

---

## 6. Cấu hình LLM

Sau khi đăng nhập, vào **LLM → New** để tạo profile. Các lựa chọn:

| Cách | Cấu hình |
| --- | --- |
| Anthropic API | Định dạng **Anthropic**, nhập API key. Hoặc đặt sẵn `ANTHROPIC_API_KEY`. |
| OpenAI / gateway tương thích | Định dạng **OpenAI Chat Completions** hoặc **OpenAI Responses**, nhập key và base URL. |
| Ollama (local, không cần key) | Chọn mẫu Ollama, giao diện đọc danh sách model đã cài. Model nên hỗ trợ tool calling. |
| Gói Claude (Pro/Max/Team) | Định dạng **Claude Code · subscription**, xem bên dưới. |

**Dùng gói Claude qua Claude Code** (không cần API key):

1. Cài Claude Code trên **máy chạy server** (bản cài binary; image Docker không kèm Claude Code).
2. Đăng nhập bằng **cùng user hệ điều hành chạy Artexx**: chạy `claude`, gõ `/login`.
3. Trong **LLM → New**, chọn **Claude Code · subscription**, chọn model (`opus`, `sonnet`, `haiku`),
   bấm **Test connection**.
4. Nếu `claude` không nằm trong `PATH`, đặt `SCOPEWEAVER_CLAUDE_CODE_BIN=/duong/dan/toi/claude`.

Artexx không đọc hay lưu thông tin đăng nhập Claude. Chỉ dùng tài khoản của chính bạn; điều khoản
Anthropic không cho dùng gói cá nhân để phục vụ người khác.

Biến môi trường tùy chọn: `SCOPEWEAVER_LLM_PROVIDER`, `SCOPEWEAVER_LLM_MODEL`,
`SCOPEWEAVER_LLM_BASE_URL`, `SCOPEWEAVER_LLM_PROXY`. Chi tiết: [docs/llm-providers.md](../llm-providers.md).

---

## 7. Đưa ra Internet qua reverse proxy (nginx)

Giữ cổng 8787 ở nội bộ, chỉ mở HTTPS 443. Phải tắt buffering để luồng sự kiện trực tiếp (SSE) hoạt động:

```nginx
location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 3600s;
}
```

---

## 8. Cập nhật

Cập nhật chỉ thay chương trình; dữ liệu (`pgdata`, `./data`, `./skills`) được giữ nguyên và schema
database tự migrate khi khởi động. Vẫn nên sao lưu `./data` và database trước khi cập nhật.

```bash
cd artexx
git pull
./update.sh          # chọn 1) Docker hoặc 2) build local
```

Hoặc thủ công với Docker: `docker compose up -d --build scopeweaver`.

> Nút **cập nhật một chạm** trong trang System configuration tải bản phát hành từ GitHub Releases.
> Repo artexx hiện chưa có bản phát hành, nên hãy cập nhật bằng `git pull` + `update.sh` như trên.

---

## 9. Kho kiến thức offline (tùy chọn)

Worker có thể tra cứu kho tài liệu cục bộ trước khi đoán payload: PayloadsAllTheThings, InternalAllTheThings, HackTricks, HackTricks Cloud, nuclei-templates, vulhub (SecLists tải riêng nếu cần). Cần có `git`.

```bash
cd <thư mục chứa binary scopeweaver>   # ví dụ thư mục chạy ./start.sh
./scripts/fetch-knowledge.sh            # tải vào ./knowledge (khoảng vài GB)
./scripts/fetch-knowledge.sh "" SecLists  # chỉ tải thêm một bộ
```

- Chạy lại script để cập nhật (`git pull`). Không cần khởi động lại server, intent kế tiếp sẽ thấy ngay.
- Đặt chỗ khác: biến `SCOPEWEAVER_KNOWLEDGE_DIR` hoặc `knowledge_dir` trong `config.json`. Với Docker, nên đặt `SCOPEWEAVER_KNOWLEDGE_DIR=/app/data/knowledge` để dữ liệu nằm trong volume.
- Khi thư mục có ít nhất một bộ tài liệu, prompt của worker được thêm đường dẫn và gợi ý `rg -il "<từ khóa>" <thư mục>`. Không có thư mục thì prompt giữ nguyên.

## 10. Xử lý sự cố thường gặp

| Hiện tượng | Cách xử lý |
| --- | --- |
| Quên mật khẩu quản trị | `./reset-password.sh` (thêm `--help` để xem tùy chọn, có chế độ cho Docker). |
| `POSTGRES_PASSWORD` báo thiếu khi `docker compose up` | Chưa tạo `.env` hoặc chưa đặt `POSTGRES_PASSWORD`. |
| Cài đặt cũ bỗng hiện trang `/setup` | Đang trỏ nhầm database. Kiểm tra dòng log `[config] Configuration file:` và `dbname`, **không** reset gì. |
| Sai thư mục skills | Xem dòng log `[config] Skill directory:`; biến `SCOPEWEAVER_SKILL_DIR` ghi đè config. |
| Xem log Docker | `docker compose logs -f scopeweaver` |
| Đổi cổng | `./start.sh -addr 127.0.0.1:9000 -proxy :9001` |
| Máy khác không mở được UI | Mặc định chỉ nghe `127.0.0.1`. Docker: đặt `SCOPEWEAVER_BIND=0.0.0.0` trong `.env`. Binary: `./start.sh -addr :8787`. |
| Đăng nhập bị khóa | Sai mật khẩu 5 lần (theo IP) sẽ bị khóa 15 phút. Đợi hết thời gian hoặc khởi động lại server; quên mật khẩu thì dùng `./reset-password.sh`. |
| Lỗi quyền ghi `./data` khi chạy Docker | Đặt `SCOPEWEAVER_UID`/`SCOPEWEAVER_GID` trong `.env` theo `id -u` / `id -g`, hoặc `chown -R 10001 data skills`. |
| Săn 0-day không dịch ngược APK/JAR | Cài `jadx` (và `apktool` cho tài nguyên Android, `ilspycmd` cho .NET) vào `PATH` của server. |

Tài liệu đầy đủ (tiếng Anh): [README.md](../../README.md).
