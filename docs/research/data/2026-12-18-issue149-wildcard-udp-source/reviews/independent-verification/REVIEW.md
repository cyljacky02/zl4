# zl4 #149：審查後的獨立驗證

`77d1c36 → f942a8b`，Linux arm64，Zig 0.17.0 ReleaseFast。這是審查證據，不是分支提交。以 `git archive` 取兩版的 `src`、build files 和 `bench/bench.zig`，在各 VM 重新編譯；未使用原作者的二進位檔。原始資料與重現工具都在本檔所在目錄。從 repo 根目錄執行 `python3 /tmp/z149-discovery.HlG8it/summarise.py` 可重算 `counts.txt`。從 GitHub 另核實 [六個測試環境通過](https://github.com/cyljacky02/zl4/actions/runs/50314971684)，CI 指向 `e0e3ecc`，至 `f942a8b` 只改文件。跨模型 explorer 回傳 HTTP 401，無結論；本次獨立性來自新編譯、另一套封包產生與檢查程式、Linux 核心觀測、不同測試窗和對照組，不是模型意見。

## 最值得另追：舊 UDP 監聽 socket 在程序退出後仍收包

**實測：#149 之前已存在；是否加劇，必須另外對照。** 假設舊程序正常退出且新程序宣告 ready 代表舊接收端已完全退場，反例成立。`src/worker.zig:1050,1290–1337` 的正常排空條件與停止邏輯在兩版相同。

- `restart.py`：每輪各用不同測試埠。四個 worker 的 IPv4 wildcard 先處理一個請求，SIGTERM、wait 確認 exit 0，重啟四個 worker。讀到 `4/4 workers running` 後，以 12 個 UDP socket 同時向 VIP 發送可辨識首包；計算 35 ms 內未到後端數。新 listener 仍用 IPv4 或改為 `[::]`，每種 12 輪。每版另有延遲 80 ms 再同埠重啟、立即換埠重啟兩種 `[::]` 對照，各 12 輪。首包有缺時額外等 80 ms 再送第二批，所有第二批都到達。

| 核心 | 同埠基準版 | 同埠分支 | 延遲或換埠對照，兩版合計 | 就緒時仍有舊 inode 的輪次中有缺包 |
|---|---:|---:|---:|---:|
| 6.12.115 | 137/288 | 133/288 | 0/576 | 30/31；看不到舊 inode 的 65 輪無缺包 |
| 6.18.68 | 0/288 | 0/288 | 0/576 | 0 輪有舊 inode；96 輪無缺包 |

- `handover.py`：為排除新程序實作、後端和暖機影響，讓閒置舊程序結束，繼任者改為普通 Python `SO_REUSEPORT` socket。12 個 client 先綁好；每組 6 次 IPv4 接手、6 次雙棧接手。觀察 125 ms 再發第二批、再收 145 ms，分辨晚到、重送和首批。總計 72 輪。6.12.115 首批缺 126/144（舊版）、132/144（分支）；6.18.68 缺 66/144、116/144。普通 socket 接替普通 socket 共 0/288。所有第二批收到，無晚到首包。這是測時序的實驗，不代表正式流量的丟包率，兩版差值也不代表回歸。
- `/proc/net/udp`：42 個缺包輪次中，41 輪在同一舊 inode 讀到從零增加的接收佇列；每個缺包對應的佇列記帳在 6.12.115 為 896 B、6.18.68 為 960 B，不是封包長度。另 1 輪舊 inode 在兩次取樣間消失。`shutdown.py` 在 6.18.68 追蹤兩版共 8 個 UDP listener 的 `shutdown(SHUT_RDWR)`，全部 `ENOTCONN`。另以普通 socket 保留一份檔案引用：首包進舊佇列；關掉最後引用後第二包到新 socket。
- **解讀**：可確定舊 socket 仍參與投遞；尚未證明最後一份 kernel 引用由哪個操作持有，更未證明 UAF。這與 [#142](https://github.com/cyljacky02/zl4/issues/142) 的 listener/control 操作何時完全結束有關，不等於 [#154](https://github.com/cyljacky02/zl4/issues/154) 已在途的後端回覆。建議獨立追蹤，先用舊 inode 消失與首包不失作驗收，不用固定延遲作修復，也不因此更改 #149 核心結論。
- 原始檔：`{floor,next}/{restart,handover}.jsonl`、`restart-v2.log`、`handover-floor.log`、`next.log`、`shutdown-next.log`、`next/end-*.strace`。最初 `traffic-v2.log` 在基準版共用埠換 family 就遇到 timeout；分開埠後才是穩態結果。`restart.log` 是早期測試工具選錯埠的無效執行，已加配置埠斷言並重跑，未計入。`traffic.log` 是初版檢查 `/proc/1` 權限不足，亦未計入。

## 6.18.68 交接差異：預先指定的第二輪判別方法

觀察到第一輪基準版缺 66/144、分支缺 116/144，差 +34.72 個百分點。每版其實只有 12 次交接，12 包共用同一組舊 socket 的生命週期，不能當成 144 個獨立樣本。先前 `[::]` 接手的差距來自 3 次整批 12 包，另外 3 次兩版相同。原先也未平衡先後順序。

另開 6.18.68 新一個測試窗，重建的二進位 SHA256 與第一輪完全相同。`balanced.py` 先固定亂數種子與 24 個時間區塊，每塊 8 對同設定的新舊版交接（繼任 socket 為 IPv4 或雙棧，兩種先後次序各兩對），外加各一組普通 socket 接替普通 socket。每對使用同一批已綁好不同埠的 client、相同的關閉前停留時間，實驗之間使用不同服務埠。只在舊組退出且 `wait()` 成功後才讓接手者綁回該服務埠。首批 12 個封包與 125 ms 後的第二批均逐一核對來源和序號。巡查 `/proc/net/udp` 至舊 inode 消失；時長自父程序 `wait()` 返回算起，並非核心最終釋放引用的精確時刻。結果用 20,000 次**整塊**重抽樣計算成對平均差的區間，不與首輪樣本合併，不把不顯著視為等效性證明。`ab_check.py` 是同一份數據的算術和分層複核，不是另一次獨立觀察。

執行 `sudo -n unshare -n -- bash run.sh balanced.py`；重算 `python3 analyse_balanced.py`、`python3 ab_check.py`。`balanced-run.log` 是最初檢查雙棧 peer 時把 mapped IPv4 tuple 當成 IPv4 tuple 的工具錯誤，只有一列，已隔離為 `next/setup-mapped-check.jsonl`；修正映射表示後從頭重跑全部配置，不計入前一次資料。

### 第二輪結果：沒有重現分支額外丟失 34.72 個百分點的現象

Linux 6.18.68；原始資料 `next/balanced.jsonl`，端點與本機檔案 SHA256 均為 `abf0df9b9a9126354009fddc673eff13d18bcdd542407f6a5ecc33ae909b104d`。保留全部 24 塊、192 對、48 個普通 UDP 對照。**這是強制在舊程序剛退出後約 0.25 ms 送封包的診斷；不是一般 zl4 重啟或生產環境的丟包率。**

| 舊接收端 → 普通 socket | 受影響交接 | 未收到的首批封包 | 125 ms 後第二批未收到 |
|---|---:|---:|---:|
| 普通 socket | 0/48 | 0/576 | 0/576 |
| `77d1c36` | 144/192 | 1551/2304 | 0/2304 |
| `f942a8b` | 139/192 | 1495/2304 | 0/2304 |

- 首批未收到的比例差（分支減基準）為 **−2.43 個百分點**，95% 整塊 bootstrap 區間 **[−11.37, +6.68]**。同資料以區塊 t 區間重算為 [−12.19, +7.32]。IPv4 接手差 −4.77、雙棧接手差 −0.09 個百分點；基準先測差 +5.47，分支先測差 −10.33。這不支持穩定的額外劣化，也不能證明等效或改善。較小差距仍有可能。先前小樣本的固定次序不能用來判定哪一版更差。
- 384 次 zl4 交接中，首批發送前仍有舊 inode 的 298 次有 283 次漏包；不見舊 inode 的 86 次全數正常。漏包的 283 次中有 271 次可直接讀到舊佇列增長，269 次恰好每個未到封包對應 960 B 核心佇列記帳。不能將其餘未捕捉到的佇列變化補成觀測值。無延遲首包在第二批才送達。
- 自 `wait()` 返回到第一次掃描完畢不見舊 inode 的時間上界，中位數基準 1.146 ms、分支 1.131 ms。兩版各有一次在 5 ms 以上仍看見舊 inode。這不是固定睡眠的處方。結果及重算：`balanced-stats.txt`、`balanced-check.txt`。
- **決策**：保留 #149 核心修正；建議 #142 以舊 listener 完全退場和首包可交付為驗收對象。沒有證明哪一個 kernel 操作持有最後引用、也沒有證明記憶體安全故障。若要建立更嚴格的非劣性結論，要先指定實務上能容忍的差距與實際的重啟時序，而非在這個刻意放大的條件下反覆加樣本。

## Spec：核心行為和邊界

1. **獨立實測：同一個 client 對多個位址，後端逆序回答。** `independent.py matrix` 用四個 worker，發送帶有序號及目標的 datagram，從後端觀察來源埠、從 client 讀實際來源；不依賴 zl4 counter 判定。每個核心測 4 種 wildcard 路徑（IPv4、IPv4 經雙棧、IPv6、IPv4-mapped wildcard），每條 48 輪 × 4 目的地，含 loopback、第二位址和本機路由前綴。每個核心基準版 720/768 來源錯誤，分支 0/768；四個目的地各自維持獨立上游埠，從 1 個變 4 個。另測已連線 client，基準版四組逾時，分支全收到。綁定位址兩版均 0/48 錯誤，仍用 1 埠。`affinity` 用一般 SO_REUSEPORT socket，兩核心 768 組 client × 4 目的位址沒有跨 worker，僅為實測配置的結論。
2. **獨立實測：大小界線。** `buffer_size 4097` 下 bound、IPv4 wildcard、IPv6 wildcard 分別轉送 4053、4025、3985 B；空、1 B 和界線長度皆完整，+1 不到後端，下一包正常。每組 `udp_dropped=udp_oversized=1`、`io_errors=0`。保留空間各 44、72、112 B。固定地址仍走普通 SEND。依分支記錄，每個 UDP session 112→144 B；有 wildcard 的 worker 每個 SQE 另加 72 B，預設 288 KiB。
3. **獨立故障注入：啟動契約。** `startcheck` 先記錄無錯的 `setsockopt` 順序，再以 `strace -e inject=setsockopt:error=ENOPROTOOPT:when=N` 分別拒絕兩個 worker 的 `IP_PKTINFO`（IPv4 / 雙棧）、`IPV6_RECVPKTINFO`、`IP_FREEBIND`，確認引發錯誤的是指定選項。兩核心共 8/8 首個 worker 被拒時 exit 1；8/8 第二個被拒時顯示 `1/1 workers running` 仍傳回正確 VIP 回覆，正常 SIGTERM 後 exit 0。這是注入失敗，不是謊稱核心自然拒絕；沒有不帶 pktinfo 的存活 listener。`src/workers.zig:108–148` 與 `README.md:71–76` 允許部分啟動，`README.md:316`、ADR-0029:60 卻保證整體拒絕。建議保留前者並明列失敗的 worker 不服務、輸出 live/configured，另加錯誤測試。
4. **獨立實測：mapped TCP 與 transparent。** 6.12.115 外部 backend 解析 PROXY v1/v2，兩者都從 `0.0.0.0` 改成 `10.9.0.100`；超出 #149 但與 ADR-0029 一致。UDP PROXY 仍依 #150 拒絕。無權限 `transparent on` 時兩版 `IP_TRANSPARENT` 皆實際回 EPERM，記錄泛用 PERM 後仍服務一般 UDP；不能把啟動成功當透明轉送證明。
5. **獨立實測：群組。** 一次 IPv4 廣播，1/4 workers 對應 1/4 上游請求和路由來源回覆，兩版、兩核心都一樣。6.12.115 標準 socket 和兩版同樣能在 `0.0.0.0` 收兩個 IPv4 群播群組 `224.0.0.1`、`239.1.2.3`，在 `[::]` 均收不到，單播控制成功。原三核心九份 `e2e-*.md:31–32` 亦為 18/90 群組列 `nothing`。分支研究報告 §4 的「群組都有回」應限定為「有投遞到 listener 的群組」；`src/main.zig:187` 及 `zl4.conf.example:100` 應限定單播。並非新回歸。

原始檔：`traffic-freshports.log`、`startcheck-next.log`、`next.log`、`extra-floor.log`、`{floor,next}/start*.trace`。主要執行：兩 VM 上 `zig build --release -Dcommit=<sha> -j3`，`sudo -n unshare -n -- bash run.sh independent.py startcheck affinity matrix groups`。`run.sh` 只在全新的網路空間設置本機位址，降權後才執行測試；`restart.py`、`handover.py`、`shutdown.py`、`extra.py` 同樣透過 `run.sh`，`extra.py` 在該私有空間另開 lo multicast。目錄固定為 VM `/tmp/d149_HlG8it`。兩個原本停止的 VM 已恢復停止。

## Standards：會影響結論的工具與數據

- **已實證**：`netlab.py:21,32–38` 不分所有權先刪除固定名稱。`canary.sh` 在私有 mount、network namespace 及獨立 tmpfs `/run` 建立 `z149h`，持有原 FD；執行分支原檔後 inode 4026532506→4026532566，名稱不再指向有 192.0.2.149 的舊空間。外層註冊數仍為 0。不可在共用主機直接執行原腳本；應只清理本次成功建立的空間。`canary-final.log` 為有效執行，前兩次因 tmpfs 檢查終止。
- **已實證**：Zig 0.17 實際 `0 passed; 1 skipped; 0 failed`（`floor/skip.log`），餵給 `mutations.py` 原解析區塊被當作 failed；這不是完整重跑變異。現有 15 組原始摘要都是真失敗、0 skipped。原 review 其餘風格異味、ADR 行號為程式碼/文件一致性，不是行為證據。
- **原資料重算**：`wildcard_e2e.py:154,168–170` 的每個新 socket 等於新 session 不成立。六份成功壓力記錄 9,600/9,600 有回覆，卻只開 9,553 sessions，僅檢查每輪同時存活 socket 是否共埠。`extra.py` 三個新 socket 先後重用同一五元組只開一個 session，證明可能性，不能追溯 47 個差額的確切原因。另一次歷史錯誤是 SO_REUSEADDR 使同時存活的 client 共用埠，曾導致 45 列少 7 包；移除後獨立診斷 19,200 次零遺失，和上面 9,600 不應相加宣稱新 session 數。
- **原資料重算**：18 組各 60 對的 replies/CPU 降幅 0.6446–3.4454%，取每對倒數後的 CPU/reply 中位數增幅為 0.6488–3.5683%（一位小數 0.6–3.6%）；`README.md:314` 及研究報告第 19 行寫錯單位。原固定地址 −0.7% 至 +2.5%，同版對照 −0.5% 至 +0.8%。`rate-recompute.tsv`。
- **獨立成本檢查**：`measure.c` + `cost.py` 在 6.18.68 用 `clock_getcpuclockid` 衡量程序 CPU；單 worker，4 flows × 16，同一固定連線窗，64 B 請求、1,200 B 回覆；每次固定 65,536 個已驗序號、長度、flow 的回覆，各組 20 對輪換先後。每 CPU 秒的回覆數中位數差：同版 −0.13%、固定 −0.45%、IPv4 wildcard +0.87%、雙棧 −3.50%。兩種 wildcard 的四分位區間均跨零；未重現 IPv4 一律變慢，未見原先 >10% 警戒，但短時間 VM 不能保證上限。`cost-next.log`、`next/cost.csv`；原 check 使用另一程式和時間窗，不應混合。

## 既有 ledger 的其他重要證據（本輪屬複核，非全數重新實測）

- 原 `vip_probe.sh` 的 `10.9.0.100 → 10.9.0.1` 令 connected client 逾時。原矩陣擴展到第二介面回程不對稱、AnyIP、IPv6 首地址（核心反而偏好第二地址）、link-local、DNAT、同埠 TPROXY。6.12.115、6.18.68、7.0.0-38 原對照每份 5/15 單播 case 成功，修正後 1 與 4 workers 每份都是 15/15。同埠 TPROXY 需要設定確實成功。位址刪除後 IPv4 回覆失敗只算 `zl4_io_errors`（#153），IPv6 仍從原地址發出。
- 不把抵達介面原樣傳回，否則不對稱路由丟包；IPv6 link-local 必須保留 ifindex，IPv6 routed prefix 需 `IP_FREEBIND`。IPv4 `ipi_spec_dst` 與 header 目的比對辨別群組；雙棧也須 `IP_PKTINFO`，否則無法辨認 IPv4 子網廣播。實際回覆 cmsg 28/36 B，雙棧接收需 68 B。不能用廣播或群播目的地作回覆來源。原 6.8 獨立 64 埠測試及兩個本輪核心均支持 wildcard reuseport 親和性，但不是所有網路拓撲的保證。
- 原壓力與 kernel source 證據：io_uring 等待時會再讀 payload 和控制資料；覆寫後回覆地址變了，而 `msghdr`、name 和 iovec 可於 SQE 被消耗後重用。6.8 的另一試驗 19/24 重試採用改寫後來源。控制資料須由 `Session.from` 活到完成；標頭、iovec 才能跟 SQE 重用。原 8 格、200 回覆實驗兩種 build 通過；三核心的 128 格換圈壓力日誌共 1,620/1,620 正確，未混入、截斷或重複。40 回覆壓力的亂序基準版也有（#155），與來源錯誤分開。6.1.y <6.1.36、6.2.y、6.3.y <6.3.13 等低於支援下限的等待重試 `EFAULT` 來自 kernel source `cac9e4418f4c`，非現場重跑。
- 早期測試曾漏掉 ifindex endian、重用 buffer 讀到舊控制資料、`Worker.init` 未配置 reply headers、`hashRemove` 未納入來源、固定地址誤啟用選項、漏掉 FREEBIND、link-local 範圍等；目前 15 個指定變異均有真失敗。`@min(out.controllen, controlRoom)` 是必要邊界。原 300 萬筆控制區 fuzz、原 arm64 全套和 x86_64 六個 CI 環境並非本輪新跑。無實體 NIC、VRF、不同埠 TPROXY 或 x86_64 namespace 的新實測。

## 資訊價值與停止理由

| 問題／機會 | 資訊價值、成本 | 處置與理由 |
|---|---|---|
| 分支有否增加快速接手時的丟包？ | 高；本輪執行約 1 分鐘 | 已完成 192 對交接。首輪差異未重現，無法證明更小的差異不存在。 |
| 舊 listener 如何在排空完成前真正退場？ | 高；需額外的 #142 生命週期測試與實作 | 已取得外部 socket、inode、接收佇列和 shutdown 對照。定位最後核心引用及修改停機流程屬另一項工作，不是 #149 的合併條件。 |
| 若必要選項拒絕、測試被跳過或名稱被佔用，會否誤報成功？ | 高；低成本 | 已故障注入、用真正 Zig SKIP 與隔離 canary 實測。應修正文案、測試判定與清理所有權，無需更多實驗才決定。 |
| 群組與透明轉送有否額外回歸？ | 中；低成本 | 已和普通 socket 或基準版對照，屬既有限制。改為全拒絕或改變群組轉送是另一次產品決策。 |
| 更廣的效能／網路支援範圍是否成立？ | 本次審查低，擴張部署宣稱時高；成本高 | 先不擴至實體 NIC、VRF、跨埠 TPROXY 或 x86_64 網路空間壓力實驗。不外推 VM 數字。 |

## 判斷和剩餘工作

#149 的穩態核心修正站得住；先校正啟動契約、probe 所有權、SKIP 判定與文件。重啟收包問題另追，不把已存在的現象歸咎給 #149。停止在可決策的界線：證明最後一個 kernel 引用與修補正常排空需要獨立的生命週期工作；實體 NIC、VRF 和不同埠 TPROXY 不是驗證這個單播修正的必要條件。沒有發布、改 issue 或改分支。
