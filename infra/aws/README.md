# AWS experiment: CloudFormation + Ansible

[netvuln.yaml](netvuln.yaml) triển khai một hệ thống mạng trong VPC `10.10.0.0/16` gồm
**6 EC2**. Collector chạy trên MGMT. Collector gọi Ansible qua SSH private
để cài hoặc đổi bản phần mềm, chạy probe và đọc facts, rồi tổng hợp snapshot
ngay trên MGMT. Mỗi EC2 giữ IP và vai trò khi đổi bản cài.

## Các máy trong hệ thống mạng

| Máy | Subnet | Phần mềm mặc định | Có thể chọn trên cùng EC2 |
| --- | --- | --- | --- |
| MGMT | `10.10.100.0/24` | Ansible và collector | Ubuntu 24.04/Python 3.12 |
| ROUTER | `10.10.1.0/24` | FRRouting 8.5.2 | FRRouting |
| WEB | `10.10.10.0/24` | nginx 1.24.0 | nginx, Apache hoặc HAProxy |
| DNS | `10.10.20.0/24` | BIND 9.18.19 | BIND hoặc dnsmasq |
| VPN | `10.10.30.0/24` | OpenVPN Server 2.6.8 | OpenVPN |
| CLIENT | `10.10.40.0/24` | OpenVPN Client 2.6.10 | OpenVPN hoặc OpenSSH Portable |

[experiment.json](experiment.json) định nghĩa bản cài mặc định. Bundle có các
phiên bản trong [sources.lock.json](sources.lock.json) để dùng cho nhiều lượt thử.
[Audit cũ](audit/IMPLEMENTATION.md) lưu bằng chứng build và pilot OpenSSH của
thiết kế trước. Hệ thống mạng 6 EC2 vẫn cần xác minh trên AWS.

Sizing mặc định là `t2.medium` cho MGMT và `t2.small` cho các target. Dùng
`--management-instance-type` hoặc `--target-instance-type` để chọn cỡ khác.

## Mạng và kiểm tra chức năng

NAT Gateway ở subnet WAN `10.10.0.0/24` ra Internet qua IGW. Các subnet private
dùng NAT Gateway cho lưu lượng ra Internet. MGMT SSH trực tiếp vào 5 target qua
IP private. SG của MGMT cho phép TCP 22 từ `0.0.0.0/0`; MGMT có IP private và
có thể truy cập qua SSM hoặc từ mạng đã có route vào VPC. Route hai chiều
giữa CLIENT và từng subnet dịch vụ trỏ qua ENI của ROUTER. Các target cho
phép SSH quản trị từ IP private của MGMT.

- CLIENT gọi HTTP vào WEB, truy vấn DNS qua UDP và TCP, và kiểm tra rule chặn
  đường SSH thẳng vào WEB.
- Khi chạy OpenVPN, CLIENT ping IP server qua tunnel. Khi chạy OpenSSH Portable,
  CLIENT kiểm tra đăng nhập bằng key vào SSH thử nghiệm trên cổng `2222`.
- ROUTER phải bật IPv4 forwarding và counter của luồng HTTP phải tăng sau lượt probe.

CloudFormation dựng mạng và NAT trước khi khởi động MGMT. MGMT chuẩn bị môi trường
Ansible, khóa SSH và chứng chỉ VPN, rồi các EC2 target mới bootstrap. Stack đạt
`CREATE_COMPLETE` khi hạ tầng đã tạo và cả 6 EC2 đã báo bootstrap thành công.
Sau đó, chạy Ansible trên MGMT để cài dịch vụ, kiểm tra chức năng và thu snapshot.

## Kiểm tra và đóng gói local

Dùng [môi trường uv đã activate](../../src/config/README.md#set-up-the-environment) và chạy từ thư mục gốc. Ansible control trên MGMT dùng Python 3.12 và [control-requirements.txt](control-requirements.txt). Các lệnh sau kiểm tra offline template, collector và cách API đọc inventory.

~~~bash
uv pip install -e ".[aws,test]"
pytest -q tests/infra tests/collector tests/retrieval/test_inventory_chat.py
cfn-lint infra/aws/netvuln.yaml
~~~

Để tạo thêm deployment plan, chuẩn bị các archive nguồn rồi đóng gói. Các lệnh sau ghi bundle và plan vào `artifacts/aws/package/`.

~~~bash
python infra/aws/sources.py
python infra/aws/package.py
python infra/aws/deploy.py --stack-name netvuln-exp-001
~~~

Lệnh deploy trên chỉ ghi plan, **không gọi AWS**. Cache và artifact nằm trong
artifacts/aws/, được gitignore. [sources.lock.json](sources.lock.json) khóa 17 archive
chính thức bằng SHA-256 quan sát qua HTTPS; chưa xác minh chữ ký nhà phát hành.
Bundle chỉ lấy code/cấu hình cho phép và archive đã khóa; không chứa .env,
credentials, khóa riêng hoặc gold. Chưa có KB/RAG/scanner trong bundle.

Bằng chứng build 16 bản trên Ubuntu 22.04 ở local build-results.json.
Các image kiểm tra tạm đã xóa theo yêu cầu; deployment không dùng chúng.
Có thể build native bằng python infra/aws/build.py --help; EC2 dùng cùng recipe.
Apt dependencies chưa khóa thành snapshot tái tạo binary từng bit; inventory ghi
lại các package thực cài.

Khi đã có log build ở `artifacts/aws/build-validation/`, đối chiếu chúng với manifest và source lock. Report mặc định được ghi vào `artifacts/aws/build-audit.json`.

~~~bash
python infra/aws/audit.py --build-results artifacts/aws/build-validation --output artifacts/aws/build-audit.json
~~~

Pilot local cho bản OpenSSH đã cài và đang chạy riêng trên loopback:

~~~bash
ANSIBLE_HOME=/tmp/netvuln-ansible-home ANSIBLE_CONFIG=infra/ansible/ansible.cfg ansible-playbook -i localhost, infra/ansible/pilot.yml
python evaluation/benchmarks/pilot.py
~~~

Playbook cần sudo để đọc tiến trình/cấu hình sshd root. Nó không tạo firewall,
route hoặc thay sshd hệ thống trên Codespace. Điều kiện chuẩn bị binary và service
riêng được ghi trong [báo cáo pilot](audit/PILOT.md).

## Chạy AWS và audit

Đặt `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` và `AWS_REGION` trong `.env`
ở repo root hoặc trong biến môi trường của tiến trình chạy launcher. Với bộ
credentials tạm thời, đặt thêm `AWS_SESSION_TOKEN`. Biến môi trường do server
cấp được ưu tiên hơn cùng biến trong `.env`; `--region` ghi đè lựa chọn region.
EC2 dùng IAM role của stack để truy cập S3 và SSM.

~~~bash
python infra/aws/deploy.py --stack-name netvuln-exp-001 --execute
~~~

--execute triển khai một stack hệ thống mạng gồm **6 EC2, 1 NAT Gateway, EBS và tài nguyên liên quan**, chưa gồm
Greenbone. Bỏ qua bucket thì launcher tạo stack artifact. Bỏ qua AMI thì nó tra SSM
Canonical một lần, kiểm tra và lưu ID cụ thể cho target 22.04/control 24.04. Có thể
truyền --ami-id và --control-ami-id đã khóa.
Chưa dự toán giá hoặc kiểm tra quota tự động; cần quyền
CloudFormation/IAM/EC2/VPC/SSM/S3 tương ứng.

### Triển khai bằng AWS CLI

Sau khi chạy bước đóng gói local, dùng bucket S3 private cùng region, hai AMI
Ubuntu đã chọn (22.04 x86_64 cho target và 24.04 x86_64 cho MGMT), và tên stack
mới. Cấp credentials cho shell dưới dạng biến môi trường. AWS CLI tải bundle
lên S3 và triển khai trực tiếp file YAML trong package.
[Tham số của `aws cloudformation deploy`](https://docs.aws.amazon.com/cli/latest/reference/cloudformation/deploy.html)

~~~bash
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
STACK=netvuln-lab-001
BUCKET=your-private-bucket
TARGET_AMI=ami-your-ubuntu-2204-id
MGMT_AMI=ami-your-ubuntu-2404-id
PACKAGE=artifacts/aws/package
BUNDLE_SHA=$(sha256sum "$PACKAGE/bundle.tar.gz" | cut -d ' ' -f 1)
PREFIX="netvuln/$STACK/$BUNDLE_SHA"

aws s3 cp "$PACKAGE/bundle.tar.gz" "s3://$BUCKET/$PREFIX/bundle.tar.gz" \
  --region "$REGION" --sse AES256

aws cloudformation deploy --region "$REGION" --stack-name "$STACK" \
  --template-file "$PACKAGE/netvuln.yaml" --s3-bucket "$BUCKET" --capabilities CAPABILITY_IAM \
  --parameter-overrides ArtifactsBucket="$BUCKET" ArtifactsPrefix="$PREFIX" \
    BundleSha256="$BUNDLE_SHA" FleetId="$STACK" AmiId="$TARGET_AMI" ControlAmiId="$MGMT_AMI"
~~~

## Cấu hình và kiểm tra hệ thống mạng sau khi tạo stack

Sau khi stack đạt `CREATE_COMPLETE`, mở phiên SSM vào instance trong output
`ManagementInstanceId`. Trên MGMT, chạy Collector để gọi playbook hiện tại với
manifest mặc định của bundle.

~~~bash
cd /opt/netvuln/repo
sudo /opt/netvuln/venv/bin/python -m collector --config /etc/netvuln/bootstrap.json
~~~

Collector lưu manifest, kết quả probe, log và snapshot vào S3. Hệ thống mạng sẵn sàng khi
`summary.json` có `complete: true`, tức đủ 5 target đúng phiên bản và các probe đạt.

## Đổi phần mềm hoặc phiên bản trên EC2 đang chạy

Trên MGMT, dùng một bản sao manifest làm cấu hình cho lượt thử. Chỉ sửa
`product_id` và `version` cho host cần đổi. Ví dụ đổi WEB từ nginx 1.24.0 lên
nginx 1.26.2, hạ về 1.24.0 hoặc chuyển sang Apache 2.4.49. Chọn phiên bản đã
có trong lock. HAProxy dùng backend HTTP cục bộ trên WEB để thực hiện probe.

~~~bash
cd /opt/netvuln/repo
sudo cp infra/aws/experiment.json /etc/netvuln/desired.json
sudoedit /etc/netvuln/desired.json
sudo /opt/netvuln/venv/bin/python -m collector --manifest /etc/netvuln/desired.json
~~~

Ansible build bản đã chọn nếu cần, trỏ service sang binary đó, restart và xác
minh PID thực sự chạy đúng binary rồi thu facts. Bản build cũ được giữ lại để
có thể chọn lại bằng manifest của lượt trước. Khi chạy một lượt thử đã đổi
phiên bản, tiếp tục truyền `--manifest`; lệnh mặc định áp lại bản cài mặc định
trong bundle.

Mỗi lần chạy có thư mục riêng /var/lib/netvuln/ansible/<run>/ và S3
<ArtifactsPrefix>/runs/ansible/<run>/: inventory, log, raw facts, snapshots,
probes, router counters và summary.json. Thiếu máy, stale snapshot, sai binary
hoặc probe lỗi làm complete=false. Xem stack events, /var/log/cloud-init-output.log,
journal netvuln-target/netvuln-firewall và build.json ở prefix của sản phẩm.

Khóa quản trị riêng ở MGMT, không phân phối xuống target. PKI trên S3 là dữ liệu
nhạy cảm, không đưa vào báo cáo công khai. Bucket artifact được giữ khi xóa stack;
xóa fleet và dữ liệu giữ lại là các thao tác riêng của operator.
