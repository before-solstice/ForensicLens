"""Materialise the synthetic classroom image from the repository fixture."""
from pathlib import Path
import gzip
import hashlib

SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "evidence_usb.dd"
SHA256 = "cd0341f0cd4f2e3f60e5d4950ebb5481c762b610dfbd2554df263f92804ae500"


def demo_image() -> str:
    if not SAMPLE.exists():
        with gzip.open(str(SAMPLE) + ".gz", "rb") as src:
            data = src.read()
        if hashlib.sha256(data).hexdigest() != SHA256:
            raise ValueError("Damaged demo archive")
        with SAMPLE.open("xb") as dst:
            dst.write(data)
    elif hashlib.sha256(SAMPLE.read_bytes()).hexdigest() != SHA256:
        raise ValueError("Existing demo image differs from fixture. Move it before retrying.")
    return str(SAMPLE)


if __name__ == "__main__":
    print(demo_image())
