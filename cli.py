import argparse, json, time, threading
from app import run_cli
p=argparse.ArgumentParser(description="ScanIQ authorized SQLi scan")
p.add_argument("url");p.add_argument("--depth",type=int,default=2)
a=p.parse_args()
run_cli(a.url,a.depth)
