"""Build optional Ozmst 286 companion with an explicit static OpenSSL 3 archive."""
import argparse
import os
from pathlib import Path
import subprocess
import sys


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cc",default="gcc")
    parser.add_argument("--crypto-archive",type=Path,required=True)
    parser.add_argument("--include",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    archive=args.crypto_archive.resolve()
    if archive.name!="libcrypto.a" or not archive.is_file():
        parser.error("Use a compatible static OpenSSL 3 libcrypto.a")
    if not (args.include/"openssl"/"bn.h").is_file():
        parser.error("Use the matching OpenSSL include directory")
    root=Path(__file__).resolve().parent
    sources=["crypto_ozmst286.c","ozmst286_alg1.c","ozmst286_alg1_generate.c","ozmst286_alg2.c"]
    command=[args.cc,"-std=c99","-O2","-Wall","-Wextra","-Werror",
             "-fvisibility=hidden","-DOZMST286_BUILD","-shared",
             "-I",str(args.include.resolve())]
    if os.name!="nt":
        command+=["-fPIC"]
    command += [str(root/f) for f in sources]
    command += [str(archive),"-Wl,--exclude-libs,ALL"]
    if os.name=="nt":
        command+=["-static-libgcc","-lws2_32","-lcrypt32","-ladvapi32","-luser32","-lbcrypt","-lgdi32"]
    elif sys.platform.startswith("linux"):
        command+=["-ldl","-pthread"]
    else:
        parser.error("Only Windows MinGW and Linux GCC are currently supported")
    args.output.parent.mkdir(parents=True,exist_ok=True)
    subprocess.run(command+["-o",str(args.output.resolve())],check=True)


if __name__=="__main__":
    main()
