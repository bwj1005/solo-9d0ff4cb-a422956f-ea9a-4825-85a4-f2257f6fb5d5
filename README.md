# HTTP/3 巡检平板演练（FastAPI + aioquic）

本仓库包含两个演练：

1. **换线演练**：巡检平板换网络时，正在上传诊断包的 HTTP/3 连接是否还能用。
   上传途中把底层 UDP 线路从旧线切到新线——两条线是**两个真实的 UDP
   socket、各自独立的临时源端口**，但 QUIC 连接和 HTTP/3 请求流始终只有一个。
   服务端必须在**新源端口**上收到后续文件字节才算换通；传完核对 SHA-256。
   可模拟新线双向断流；超过设定上限仍未换通则判定失败，并从仍可用的旧线
   继续原上传。
2. **会话恢复演练**：平板每次上传都新建连接，给接收端加上 QUIC 会话恢复
   （RFC 9001 §4.6）。值班员设定票据保留时长并发起一次真实握手；客户端领到
   票据、两端都把重启所需数据落盘后接口才返回回执。重启服务后凭原回执发起
   新的 HTTP/3 样例上传：票据仍有效就恢复会话，过期（期限从签发时起算，
   服务停了也照常到期）就走完整握手。两种握手都完成上传并核对 SHA-256，
   接口按真实握手结果报告是否恢复。

## 目录结构

```
app/
  main.py        FastAPI 控制面（/docs、演练启动/状态/复位、会话恢复接口）+ aioquic 服务生命周期
  quic_paths.py  DualPathProtocol：一个 QuicConnection 挂两条 UDP 线路，支持切换/断流
  drill.py       DrillRunner：分块上传、途中换线、超时判定、失败回退
  h3_server.py   HTTP/3 上传服务端：按 UDP 源端口统计字节、SHA-256 校验、记录握手结果
  resumption.py  会话恢复：票据签发/落库/查找、回执、恢复上传客户端
  state.py       进程内演练状态存储
  certs/         首次启动自动生成的自签名证书（cert.pem / key.pem）
scripts/
  e2e_verify.py       换线演练端到端校验（仅走控制面 API，两种场景，22 项断言）
  e2e_resumption.py   会话恢复分阶段校验（handshake/upload/status/reset/smoke）
  observe_drill.py    用 /proc/net/udp 采样，证明两个源端口 socket 同时真实存在
Dockerfile
docker-compose.yml
requirements.txt
```

## 用 Docker Compose 启动

```bash
docker compose up --build
# 浏览器打开 http://localhost:8000/docs ，在 Swagger UI 里直接演示
```

- `POST /drill/start`：启动一次换线演练（后台任务），参数均可调
- `GET  /drill/status`：查询换线结果、两个源端口、请求流、已收字节数、校验结果
- `POST /drill/reset`：复位状态（演练进行中会返回 409）

会话恢复演练（详见下文）：

- `POST /resumption/handshake`：设定票据保留时长，发起真实握手并签发票据
- `POST /resumption/upload`：凭回执发起样例上传，报告是否恢复了会话
- `GET  /resumption/status`：回执、两端票据登记簿（脱敏）、最近结果
- `POST /resumption/reset`：清空回执与票据登记簿（含磁盘文件）

同一时刻只允许一个演练：上一演练状态变为 completed 后，连接拆除（约
0.1–0.2 秒，最坏 2 秒兜底超时）期间启动/复位仍会收到 409，客户端应稍候
重试（`scripts/e2e_verify.py` 已内置退避重试）。

不用 Docker 时的本地跑法：

```bash
python -m venv --without-pip .venv   # 若系统带 ensurepip 可省略后续引导
.venv/bin/python get-pip.py          # 仅在没有 pip 时需要
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
.venv/bin/python -I scripts/e2e_verify.py
```

## 会话恢复演练：从 /docs 演示

票据、回执等重启必需的数据都落在状态目录（容器内 `/srv/data`，由
named volume `h3-drill-data` 持久化；可用 `H3_DRILL_STATE_DIR` 改路径），
`docker compose restart` 后仍然有效。

1. **签发票据**：`POST /resumption/handshake`，body 如
   `{"ticket_ttl_seconds": 300}`。服务端完成一次真实完整握手并签发
   TLS 会话票据；平板端领到票据后，两端各自把重启所需数据写入
   `server_tickets.json` / `client_tickets.json`（原子写 + fsync），
   接口重新读盘确认两份数据都在，**之后才返回回执**。回执里有
   `receipt_id`、`ticket_id`、`issued_at`、`expires_at`。
2. **重启服务**：`docker compose restart h3-drill`。
3. **凭回执上传**：`POST /resumption/upload`，body 如
   `{"receipt_id": "<第1步的 receipt_id>", "file_size": 65536}`。
   - 票据未过期 → 恢复会话（1-RTT 恢复握手，服务端不再发送证书）；
   - 票据已过期（或服务端不认识）→ 自动回退完整握手。
   两种握手都完成上传、服务端核对 SHA-256，响应里的
   `session_resumed` / `verdict` 取自两端 `HandshakeCompleted` 事件的
   **真实结果**，不是按预期推断。
4. **过期演示**：把 `ticket_ttl_seconds` 设小（如 10 秒），签发后重启并
   等超过该时长再上传，即可看到 `verdict=full_handshake`。期限从签发时
   起算、按墙钟时间，服务停止期间照常到期。

命令行等价物（分阶段脚本，只走控制面 API）：

```bash
python -I scripts/e2e_resumption.py handshake --ttl 300 --save /tmp/r1.json
docker compose restart h3-drill
python -I scripts/e2e_resumption.py upload --receipt-file /tmp/r1.json --expect resumed
python -I scripts/e2e_resumption.py handshake --ttl 8 --save /tmp/r2.json
docker compose stop h3-drill && sleep 12 && docker compose start h3-drill
python -I scripts/e2e_resumption.py upload --receipt-file /tmp/r2.json --expect full
```

## 演练参数（/docs 中有完整说明）

### 换线演练（POST /drill/start）

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `file_size` | 262144 | 样例诊断包字节数（随机数据，SHA-256 随请求头上报） |
| `chunk_size` | 8192 | 每个上传分块大小 |
| `switch_after_bytes` | 65536 | 上传达到该偏移后触发换线 |
| `blackout_new_line` | false | true 时模拟新线**双向**断流（收发都在 QUIC 层前丢弃） |
| `switch_timeout_seconds` | 4.0 | 换通判定上限；超时即失败并回退旧线 |
| `chunk_interval_seconds` | 0.05 | 分块发送间隔，便于逐块观察换线过程 |

### 会话恢复（POST /resumption/handshake、/resumption/upload）

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `ticket_ttl_seconds` | 300 | 票据保留时长（秒，5–86400），从签发时起算、按墙钟到期 |
| `receipt_id` | — | 第 1 步回执的 receipt_id |
| `file_size` | 65536 | 样例诊断包字节数 |
| `chunk_size` | 8192 | 每个上传分块大小 |

## 实现要点

1. **同一条 QUIC 连接、同一个请求流**
   `DualPathProtocol` 只创建一个 `QuicConnection`，但通过
   `create_datagram_endpoint` 绑定两个 UDP socket（旧线/新线，不同源端口）。
   `transmit()` 把 aioquic 产出的数据报发到当前活动线路；两条线上收到的
   数据报都喂给同一个连接。HTTP/3 请求只 `get_next_available_stream_id()`
   一次（客户端双向流 id 为 0），换线期间不新建连接、不新建流。
2. **换线就是 QUIC 连接迁移（RFC 9000 §9）**
   切换活动 socket 后，后续 1-RTT 报文从新源端口发出。服务端 aioquic 发现
   对端地址变化，自动发 PATH_CHALLENGE，客户端回 PATH_RESPONSE，校验通过后
   服务端把新路径提升为活动路径。整个迁移由 aioquic 1.9.3 完成，应用层无感。
3. **换通判据**
   服务端在 `datagram_received` 记录每个数据报的 UDP 源端口，按端口累计
   HTTP/3 载荷字节。只有新端口计数 > 0，客户端才把 `switch.result` 置为
   `success`。旧线端口只应有换线前的字节。
4. **新线双向断流与失败回退**
   `blackout_new_line=true` 时，新线 socket 的入站数据报在进入 QUIC 层前
   丢弃，出站数据报在 `transmit()` 中丢弃并计入
   `dropped_outbound_by_port`。PATH_CHALLENGE/RESPONSE 无法完成，服务端
   新端口永远收不到字节。到达 `switch_timeout_seconds` 后：
   - `switch.result = failed_fallback`；
   - 活动线路切回旧线 socket（旧线全程未断）；
   - QUIC 的重传把断流期间未确认的数据经旧线补送，上传在**原连接、原流**
     上继续直至完成，SHA-256 仍须一致。
5. **SHA-256 校验**
   客户端对样例文件算 SHA-256 并放入 `x-expected-sha256` 请求头；服务端
   流式累计哈希，流结束时比对，一致回 200，不一致回 400，结果写入状态接口。
6. **自签名证书**
   首次启动自动生成 EC P-256 证书（`app/certs/`），客户端在本地演练中
   关闭证书校验（`verify_mode=False`）。
7. **会话恢复（RFC 9001 §4.6，aioquic 1.9.3）**
   - 服务端：`serve(..., session_ticket_handler=..., session_ticket_fetcher=...)`。
     签发票据时 handler 把票据（标签、恢复密钥、有效期等）落盘到
     `server_tickets.json`；客户端出示票据标签时 fetcher 查库返回票据，
     **过期与否由 aioquic 的 TLS 层按墙钟 `is_valid` 自行判定**，过期或
     查不到都自动回退完整握手。
   - 客户端（平板）：`QuicConfiguration.session_ticket` 放入持久化在
     `client_tickets.json` 的票据即会尝试恢复；票据过期时 aioquic 干脆
     不出示，直接完整握手。
   - 保留时长：aioquic 线上 `ticket_lifetime` 固定 24 小时，值班员设定的
     保留时长在两端落库时钳制 `not_valid_after = 签发时刻 + TTL` 实现，
     起算点是签发时刻、按墙钟计时，服务停止期间照常到期。
   - 回执：客户端领到票据、两端文件重新读盘确认存在后才返回；回执本身
     也持久化（`receipts.json`），重启后凭 `receipt_id` 找到对应票据。
   - 结果判定：上传接口的 `session_resumed` 取客户端
     `HandshakeCompleted.session_resumed` 与服务端同名字段两者皆为真；
     另附 `server_certificate_presented`（恢复时服务端不发证书）、服务端
     票据查找结果（`found_valid` / `found_expired` / `unknown`）作为佐证。
   - 只用 1-RTT 恢复，不用 0-RTT：票据落库时 `max_early_data_size=None`。
   - 换线演练的客户端不提供 psk_kex_modes，服务端不会为它签发票据，
     两个演练互不干扰。

## 状态接口字段（GET /drill/status 摘要）

```jsonc
{
  "phase": "completed",                 // idle|running|completed|checksum_failed|error
  "client_connection_id_hex": "...",    // 客户端侧连接 ID，全程不变
  "old_source_port": 41421,
  "new_source_port": 48438,             // 两条线真实不同的 UDP 源端口
  "request_stream_id": 0,               // 唯一请求流
  "client_bytes_sent": 131072,
  "client_sent_by_port": {"41421": 32768, "48438": 98304},
  "blackout_active": false,
  "dropped_outbound_by_port": {},       // 断流时新线被丢弃的出站字节
  "switch": {
    "started_at": "...", "deadline_at": "...",
    "result": "success",                // success | failed_fallback
    "detail": "...", "switched_at": "...", "fell_back_at": null
  },
  "server": {
    "connection_id_hex": "...",         // 服务端侧连接 ID，全程不变
    "bytes_received_total": 131072,
    "bytes_received_by_port": {"41421": 32768, "48438": 98304},
    "first_new_line_byte_at": "...",    // 新线首个字节到达时间，断流时为 null
    "upload_complete": true,
    "expected_sha256": "...", "actual_sha256": "...",
    "checksum_ok": true, "response_status": 200
  }
}
```

## 会话恢复接口响应（摘要）

`POST /resumption/handshake` → 201：

```jsonc
{
  "receipt_id": "d0928f612ecf",
  "ticket_id": "f4e6588e8638ed77",      // 票据标签的 SHA-256 指纹（不含标签本身）
  "issued_at": "...", "expires_at": "...", "ticket_ttl_seconds": 300,
  "persistence": {                       // 返回回执前重新读盘确认
    "server_persisted": true, "client_persisted": true,
    "state_dir": "/srv/data"
  },
  "handshake": {"session_resumed": false, "server_certificate_presented": true, ...}
}
```

`POST /resumption/upload` → 200：

```jsonc
{
  "verdict": "resumed",                  // resumed | full_handshake
  "session_resumed": true,               // 两端 HandshakeCompleted 皆为真才为真
  "ticket": {
    "client_ticket_found": true,
    "client_view_valid_at_connect": true,
    "offered_by_client": true,           // aioquic 实际是否出示了票据
    "remaining_seconds_at_connect": 287.5
  },
  "handshake": {
    "session_resumed": true,
    "server_certificate_presented": false,   // 恢复时服务端不发证书
    "server_view": {"session_resumed": true, ...},
    "server_ticket_lookup": {"outcome": "found_valid"}  // found_expired|unknown
  },
  "upload": {"checksum_ok": true, "response_status": 200,
             "expected_sha256": "...", "actual_sha256": "..."}
}
```

## 实测结果（本地，aioquic 1.9.3 / Python 3.11）

换线演练：`scripts/e2e_verify.py` 22 项断言全部通过，覆盖两种场景：

- **正常换线**：`switch.result=success`；服务端按端口计数
  `{旧端口: 换线前字节, 新端口: 其余全部字节}`；新线首字节时间有记录；
  SHA-256 一致、HTTP 200；请求流恒为 0，连接 ID 全程不变。
- **新线双向断流**：`switch.result=failed_fallback`；服务端新端口计数为 0、
  `first_new_line_byte_at=null`；新线出站丢弃字节有计数；回退旧线后
  131072 字节全部从旧端口收齐，SHA-256 仍一致、HTTP 200。
- 另测 512KB/1MB 文件、1s 短超时、并发 409 与参数 422 校验，均符合预期。
- `observe_drill.py` 通过 `/proc/net/udp` 采样确认演练期间两个源端口的
  UDP socket 同时存在。

会话恢复演练（`scripts/e2e_resumption.py`，进程级重启均核对 PID 确实更换）：

- **冒烟**：签发后立即上传，`verdict=resumed`，两端 `session_resumed=true`，
  服务端未发证书，SHA-256 一致。
- **重启恢复**：TTL=300s 签发 → 杀掉进程重启 → 凭原回执上传，
  服务端从 `server_tickets.json` 认出票据（`found_valid`），
  `verdict=resumed`，SHA-256 一致。
- **过期回退**：TTL=8s 签发 → 停服 12s（到期发生在停机期间）→ 重启上传，
  客户端不再出示过期票据，`verdict=full_handshake`，上传照常完成。
- **服务端强制过期**：篡改客户端票据文件把有效期改长，客户端出示了
  服务端认定已过期的票据，服务端 TLS 层拒绝（`found_expired`），
  回退完整握手，上传照常完成。
- **服务端不认得**：删掉 `server_tickets.json` 后客户端出示有效票据，
  查找结果 `unknown`，回退完整握手。
- **边界**：未知回执 404；TTL 内同一回执可重复恢复；客户端票据文件
  丢失时按 `client_ticket_found=false` 走完整握手；`/resumption/reset`
  清空全部登记簿与磁盘文件；换线演练不会触发票据签发。

## 余项 / 局限

- 演练客户端与 HTTP/3 服务端在同一容器内经 loopback 通信；“两条线”是两个
  独立 UDP 源端口，真实平板上对应两块网卡/两个上行链路，部署到真实网络时
  把 `bind_line` 的本地地址换成各自网卡地址即可。
- 断流通过在 QUIC 层之前丢包模拟，不涉及内核/网卡级故障注入。
- 证书为本地自签名；生产场景需替换为受信证书并开启客户端校验。
- 换线演练状态保存在进程内存，单实例、同时只允许一个演练（并发启动返回 409）。
- 会话恢复只演练 1-RTT 恢复，不演练 0-RTT 数据；票据以 JSON 明文存放
  （本地演练），生产应使用加密票据或专用密钥管理系统。
- 服务端按 TLS 惯例在每次握手后轮换票据，轮换票据也会登记；演练客户端
  只保留 handshake 接口签发的票据，回执与之一一对应。
- 票据期限由两端各自按墙钟判定，依赖宿主机时钟准确。
