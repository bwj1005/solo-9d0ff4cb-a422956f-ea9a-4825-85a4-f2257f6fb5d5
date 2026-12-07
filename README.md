# HTTP/3 巡检平板换线演练（FastAPI + aioquic）

本地演练“巡检平板换网络时，正在上传诊断包的 HTTP/3 连接是否还能用”。
上传途中把底层 UDP 线路从旧线切到新线——两条线是**两个真实的 UDP
socket、各自独立的临时源端口**，但 QUIC 连接和 HTTP/3 请求流始终只有一个。
服务端必须在**新源端口**上收到后续文件字节才算换通；传完核对 SHA-256。
可模拟新线双向断流；超过设定上限仍未换通则判定失败，并从仍可用的旧线
继续原上传。

## 目录结构

```
app/
  main.py        FastAPI 控制面（/docs、演练启动/状态/复位）+ aioquic 服务生命周期
  quic_paths.py  DualPathProtocol：一个 QuicConnection 挂两条 UDP 线路，支持切换/断流
  drill.py       DrillRunner：分块上传、途中换线、超时判定、失败回退
  h3_server.py   HTTP/3 上传服务端：按 UDP 源端口统计字节、SHA-256 校验
  state.py       进程内演练状态存储
  certs/         首次启动自动生成的自签名证书（cert.pem / key.pem）
scripts/
  e2e_verify.py  仅通过控制面 API 的端到端校验（两种场景，22 项断言）
  observe_drill.py 用 /proc/net/udp 采样，证明两个源端口 socket 同时真实存在
Dockerfile
docker-compose.yml
requirements.txt
```

## 用 Docker Compose 启动

```bash
docker compose up --build
# 浏览器打开 http://localhost:8000/docs ，在 Swagger UI 里直接演示
```

- `POST /drill/start`：启动一次演练（后台任务），参数均可调
- `GET  /drill/status`：查询换线结果、两个源端口、请求流、已收字节数、校验结果
- `POST /drill/reset`：复位状态（演练进行中会返回 409）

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

## 演练参数（/docs 中有完整说明）

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `file_size` | 262144 | 样例诊断包字节数（随机数据，SHA-256 随请求头上报） |
| `chunk_size` | 8192 | 每个上传分块大小 |
| `switch_after_bytes` | 65536 | 上传达到该偏移后触发换线 |
| `blackout_new_line` | false | true 时模拟新线**双向**断流（收发都在 QUIC 层前丢弃） |
| `switch_timeout_seconds` | 4.0 | 换通判定上限；超时即失败并回退旧线 |
| `chunk_interval_seconds` | 0.05 | 分块发送间隔，便于逐块观察换线过程 |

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

## 实测结果（本地，aioquic 1.9.3 / Python 3.11）

`scripts/e2e_verify.py` 22 项断言全部通过，覆盖两种场景：

- **正常换线**：`switch.result=success`；服务端按端口计数
  `{旧端口: 换线前字节, 新端口: 其余全部字节}`；新线首字节时间有记录；
  SHA-256 一致、HTTP 200；请求流恒为 0，连接 ID 全程不变。
- **新线双向断流**：`switch.result=failed_fallback`；服务端新端口计数为 0、
  `first_new_line_byte_at=null`；新线出站丢弃字节有计数；回退旧线后
  131072 字节全部从旧端口收齐，SHA-256 仍一致、HTTP 200。
- 另测 512KB/1MB 文件、1s 短超时、并发 409 与参数 422 校验，均符合预期。
- `observe_drill.py` 通过 `/proc/net/udp` 采样确认演练期间两个源端口的
  UDP socket 同时存在。

## 余项 / 局限

- 演练客户端与 HTTP/3 服务端在同一容器内经 loopback 通信；“两条线”是两个
  独立 UDP 源端口，真实平板上对应两块网卡/两个上行链路，部署到真实网络时
  把 `bind_line` 的本地地址换成各自网卡地址即可。
- 断流通过在 QUIC 层之前丢包模拟，不涉及内核/网卡级故障注入。
- 证书为本地自签名；生产场景需替换为受信证书并开启客户端校验。
- 状态保存在进程内存，单实例、同时只允许一个演练（并发启动返回 409）。
