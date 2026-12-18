"""Click command group `cloudrobo model-package` (runs on networked ops host)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

import click

from ..common.errors import ModelEdgeError


@click.group(name="model-package")
def model_package() -> None:
    """离线模型包下载命令组（仅在有网运维机执行）"""
    pass


@model_package.command("download")
@click.option("--robot-id", required=True, help="机器人 ID")
@click.option("--asset-id", required=True, help="模型资产 ID")
@click.option("--version-id", required=True, help="模型版本号")
@click.option("--device-id", default=None, help="设备指纹（64 位小写 hex）")
@click.option(
    "--device-id-file",
    default=None,
    type=click.Path(exists=True, dir_okay=False),
    help="从 collect_deviceid 输出的 device_id.txt 读取设备指纹",
)
@click.option("--robot-sn", required=True, help="机器人序列号（与端侧一致）")
@click.option("--output-dir", required=True, type=click.Path(file_okay=False), help="离线包落盘输出目录")
@click.option("--endpoint", default=None, help="pilot-manager 服务地址覆盖")
@click.option("--idempotency-key", default=None, help="可选幂等键（默认自动生成 UUID）")
@click.option("--json-output", "as_json", is_flag=True, default=False, help="以 JSON 格式输出")
def download_cmd(
    robot_id: str,
    asset_id: str,
    version_id: str,
    device_id: Optional[str],
    device_id_file: Optional[str],
    robot_sn: str,
    output_dir: str,
    endpoint: Optional[str],
    idempotency_key: Optional[str],
    as_json: bool,
) -> None:
    """向云端申请设备绑定授权材料并下载离线模型包（生成 CHECKSUMS.json v2）"""
    resolved_device_id = (device_id or "").strip()
    if not resolved_device_id and device_id_file:
        text = Path(device_id_file).read_text(encoding="utf-8").strip()
        resolved_device_id = text.splitlines()[0].strip() if text else ""
    if not resolved_device_id:
        click.echo("错误: 必须通过 --device-id 或 --device-id-file 提供设备指纹", err=True)
        sys.exit(1)

    from .downloader import ModelPackageDownloader  # lazy import

    try:
        downloader = ModelPackageDownloader(endpoint=endpoint)
        result = downloader.download(
            robot_id=robot_id,
            asset_id=asset_id,
            version_id=version_id,
            device_id=resolved_device_id,
            robot_sn=robot_sn,
            output_dir=Path(output_dir),
            idempotency_key=idempotency_key,
        )
    except ModelEdgeError as e:
        click.echo("[{0}] {1}".format(e.code, e.message), err=True)
        sys.exit(1)
        return

    if as_json:
        click.echo(
            json.dumps(
                {
                    "robot_id": result.robot_id,
                    "asset_id": result.asset_id,
                    "version_id": result.version_id,
                    "output_dir": str(result.output_dir),
                    "checksum_file": str(result.checksum_file),
                    "idempotency_key": result.idempotency_key,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        click.echo("Downloaded {0}@{1} -> {2}".format(result.asset_id, result.version_id, result.output_dir))
        click.echo("Generated checksums: {0}".format(result.checksum_file))
