# Linux 接收端部署与灾后取回

这是管理员部署模板。请先用隔离的合成仓库演练。不要将主密码、Keyfile、纸质份额或离线工具目录复制到小主机。每个库独享一套服务、仓库和账本。系统模板使用固定部署路径，不依赖登录目录。

## 信任边界

Windows 只有一个受限的 OpenSSH 上传身份。接收端先检查目录表和旧哈希，再按需索取缺少的密文。它本地重建 PAR2 并核验，使用管理员设置的本机 restic 身份向 [rest-server 的追加模式](https://github.com/restic/rest-server#append-only-mode) 提交。成功后才刷入账本、返回收据。Windows 无法指定远端路径，无法读取远端内容，也没有 restic 管理权限。SSH 服务端会获知文件名、长度、哈希、公开参数和同步时间，归档请用无意义的代号。

只在可信的单用户小主机上使用此回环 HTTP 模板。仓库是独立的 restic 外层封装，库和归档的 Argon2id 与 AEAD 均未改变。不要把本端 HTTP 服务暴露到局域网或公网。若跨主机拆分服务，应改用经过验证的 TLS。对上传账号设置磁盘配额、连接时限和并发限制，避免无限追加耗尽空间。上传者仍可能提交新哈希的垃圾，因此首次建档和异常变化需要离线核验。

## 1　准备主机

需要 Python 3.11+、par2cmdline、GNU coreutils、restic、rest-server、OpenSSH、systemd、btrfs-progs、rclone。建议核对来源、版本和签名。把本目录的上级 sidecar 整体安装到 /opt/uvside，归 root 持有，其他账号只读。确保 rest-server 的路径与单元一致。预先建立不共用权限的 uvrecv 和 uvrest 系统账号及同名组。uvrecv 需要能执行强制命令的 shell，禁用口令和交互登录，uvrest 无需登录。确保 uvrecv 的 home 不在用户真实目录，可使用只读的 /opt/uvside。

以下是全新主机的配置示例。/srv/uvside 必须已挂载在本地 Btrfs 上，live 必须是新子卷，repo 必须是普通子目录。gfs 与 live 同一文件系统且互不嵌套。

~~~sh
install -d -m 0711 /srv/uvside /etc/uvside
btrfs subvolume create /srv/uvside/live
chmod 0711 /srv/uvside/live
install -d -o uvrest -g uvrest -m 0700 /srv/uvside/live/repo
install -d -m 0700 /srv/uvside/gfs /srv/uvside/gfs-tmp
install -d -o uvrecv -g uvrecv -m 0700 /srv/uvside/scratch
python3 -I -B /opt/uvside/uvside.py init --store /srv/uvside/store
cd /srv/uvside/store
chown root:uvrecv .
chmod 0750 .
chown uvrecv:uvrecv objects sets
chmod 0700 objects sets
chown root:uvrecv busy ledger.log
chmod 0640 busy
chmod 0660 ledger.log
install -o uvrecv -g uvrecv -m 0600 /dev/null last-ok
chattr +a ledger.log
lsattr ledger.log
~~~

仅主密码的独立新库在 init 时增加 --single-factor，两端策略必须一致。若文件系统不能设置或验证 [仅追加属性](https://man7.org/linux/man-pages/man1/chattr.1.html)，先停止部署。账本所在目录不能让 uvrecv 重命名或替换文件。last-ok 是预先创建的空时间戳文件。另备可信的异地账本和最新行，避免只依赖同一台主机上的哈希链。

## 2　限制入口和初始化仓库

- 将 sshd-match.conf 内容放到 sshd_config 末尾，在全局禁用用户环境注入。仅将上传用 SSH **公钥**放入 /etc/uvside/authorized_keys，由 root 管理，建议限制来源地址、使用 restrict。检查 sshd -t 及匹配后的配置再重载。保留独立管理员入口，测试 shell、转发及其他命令均被拒绝。禁用此账号的其他登录途径。
- 以交互方式创建 /etc/uvside/htpasswd，仅供 uvrest 读取。可用 htpasswd -B -c /etc/uvside/htpasswd uvrecv 首次创建。HTTP 身份与系统身份是两套凭据。为 uvrecv 单独准备 /etc/uvside/repo 和 /etc/uvside/unlock，均由 root 持有、组 uvrecv 只读。前者是带 HTTP 基本认证的单行 [restic REST 仓库地址](https://restic.readthedocs.io/en/stable/030_preparing_a_new_repo.html#rest-server)，使用回环端口 8765 和路径 /uvrecv/vault/，对认证字段作 URL 编码。后者是独立的 restic 仓库解锁材料。使用可信的凭据配置程序，禁用编辑器交换文件、备份和历史。不得复用 USBVault 的解锁材料。离线分开保管仓库的灾后访问资料。
- 安装本目录所有 .service 和 .timer 单元到系统单元目录。模板假定 /usr/bin/wall 可用，检查实际路径和终端通知。不要在服务日志中输出参数或文件内容。

~~~sh
systemd-analyze verify /etc/systemd/system/uv-*.service /etc/systemd/system/uv-*.timer
systemctl daemon-reload
systemctl enable --now uv-rest.service
sudo -u uvrecv TMPDIR=/srv/uvside/scratch restic --no-cache --repository-file /etc/uvside/repo --password-file /etc/uvside/unlock init
~~~

仅在全新仓库上初始化一次。先完成一次 Windows 合成同步，再手动启动 uv-weekly.service。巡检按账本遍历所有已提交集合，逐对象校验公开头、实际长度、SHA-256、PAR2，重复引用只读一次，随后执行 sha256sum -c 和 restic check --read-data。连续 14 天没有成功收据也告警。全读耗时较长，安排在停写窗口，互斥锁忙时失败并告警，请检查后重试。

## 3　只读快照与异地副本

用独立、无删除权限的服务身份配置 /etc/uvside/offsite.conf，限 root 可读。模板目的地为 offsite:uvside。应由存储端启用对象锁定、版本控制或独立的不可变保留策略。优先选择无需把访问令牌写回配置文件的后端。勿将挂载的远端映射回上传账号。

每天 UTC 01:00，gfs.py 在接收锁内封存账本，创建 [Btrfs 只读快照](https://btrfs.readthedocs.io/en/latest/btrfs-subvolume.html)，用 [rclone copy](https://rclone.org/commands/rclone_copy/) 和 --immutable 推送仓库，排除锁文件，最后推送带日期的账本。快照容纳当天截止时刻之前已提交的版本。相同日期重试复用当日快照。发现时钟倒退、快照可写、传输失败时停止，不清理历史。

在测试目的地先运行一次不含 --prune 的脚本。此模式**仍会创建当日快照并推送**，仅列出满足清理条件的日期。正式计时器的 --prune 只清理 gfs 下名称匹配 uv-YYYY-MM-DD 的过期只读子卷，保留最近 7 个有备份的日、4 个 ISO 周、12 个月及每年最后一份，取并集。禁止在此目录放入其他同名子卷。该策略不删除 restic 历史、对象缓存或异地文件。单独监控空间，禁止向上传端授予 forget 或 prune 权限。

~~~sh
systemctl start uv-weekly.service
python3 -I -B /opt/uvside/linux/gfs.py
systemctl enable --now uv-gfs.timer uv-weekly.timer
systemctl list-timers uv-gfs.timer uv-weekly.timer
~~~

每周日 UTC 04:00 左右巡检。失败时 uv-alert.service 置位 /srv/uvside/ALERT 并通知本机终端。强制接收命令失败时置位 /srv/uvside/scratch/RECEIVE-ALERT，Windows 同步也返回失败。把两个标志接入已有的本机告警设施。尚未配置邮件或云通知。排障后由管理员确认并清除标志，不自动复位。若休眠补跑导致任务交叠，检查单元状态和锁后重试。定期从异地实际取回并校验，不能只看传输退出码。

## 4　灾后检出

1. 停止接收，物理保护原盘。取可信只读快照内的 repo/uvrecv/vault 与同日 anchor.log，或取异地的对应目录和 anchors 下的独立账本。先与离线保存的最新账本行核对。不要以远端自报的最新时间替代可信记录。
2. 在隔离恢复机上把仓库复制到新目录。通过受保护的本地 restic 仓库配置定位取回的副本，使用独立的仓库解锁材料。核对账本每行的序号、前序摘要、主库摘要、集合 ID、清单摘要、行摘要。用 restic snapshots --tag 后接选定集合 ID 找到完整快照 ID，再用 restic restore 后接完整快照 ID 和 --target 指定空目录。不要在生产端执行还原。
3. 还原目录内应有 objects 和 sets。把配套可信账本复制为同层 ledger.log，创建一个空的普通文件 busy。不要执行 init。用 Checkout.ps1 的 -Snapshot 显式指定该集合 ID，必要时附加 -Repair。检出会验证账本链、目录表、清单、公开头和最终文件摘要。单个 restic 快照不含其他代全部对象，整库 audit 仅在取回全部集合后使用。
4. 将检出副本带到可信离线机，依照应急卡操作。发现历史哈希时保留原水位，先以 usbvault-recover view 核对同库代数。不要清空账本、改写序号或用旧库直接覆盖 A 盘。合法重建须另建隔离仓库，封存原账本。
