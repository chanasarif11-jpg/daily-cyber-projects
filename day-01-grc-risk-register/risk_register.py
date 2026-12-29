#!/usr/bin/env python3
"""GRC Risk Register CLI.

Add, list, score and export information-security risks.
Risk score = likelihood (1-5) x impact (1-5).
"""
import argparse, csv, json, sys
from dataclasses import dataclass, asdict
from pathlib import Path

@dataclass
class Risk:
    id: int
    title: str
    asset: str
    threat: str
    likelihood: int
    impact: int
    owner: str = ""
    control: str = ""
    framework: str = ""  # e.g. ISO 27001 A.5.1 / NIST CSF ID.RA

    @property
    def score(self): return self.likelihood * self.impact
    @property
    def level(self):
        s=self.score
        return "Critical" if s>=20 else "High" if s>=15 else "Medium" if s>=8 else "Low"

def load(path):
    p=Path(path)
    if not p.exists(): return []
    return [Risk(**r) for r in json.loads(p.read_text())]

def save(path, risks):
    Path(path).write_text(json.dumps([asdict(r) for r in risks], indent=2))

def validate(v,name):
    if not 1<=v<=5: raise SystemExit(f"{name} must be between 1 and 5")

def main(argv=None):
    ap=argparse.ArgumentParser(description="GRC Risk Register")
    ap.add_argument("--file",default="risks.json",help="JSON data file")
    sub=ap.add_subparsers(dest="cmd",required=True)
    a=sub.add_parser("add",help="add a risk")
    a.add_argument("title"); a.add_argument("--asset",required=True); a.add_argument("--threat",required=True)
    a.add_argument("--likelihood",type=int,required=True); a.add_argument("--impact",type=int,required=True)
    a.add_argument("--owner",default=""); a.add_argument("--control",default=""); a.add_argument("--framework",default="")
    sub.add_parser("list",help="list risks by score")
    e=sub.add_parser("export",help="export risks to CSV"); e.add_argument("csv_file")
    sub.add_parser("summary",help="count risks by level")
    args=ap.parse_args(argv)
    risks=load(args.file)
    if args.cmd=="add":
        validate(args.likelihood,"likelihood"); validate(args.impact,"impact")
        risk=Risk(id=(max((r.id for r in risks),default=0)+1),title=args.title,asset=args.asset,
                  threat=args.threat,likelihood=args.likelihood,impact=args.impact,
                  owner=args.owner,control=args.control,framework=args.framework)
        risks.append(risk); save(args.file,risks)
        print(f"Added #{risk.id} {risk.title} — score {risk.score} ({risk.level})")
    elif args.cmd=="list":
        if not risks: print("No risks yet."); return
        for r in sorted(risks,key=lambda x:-x.score):
            print(f"#{r.id} [{r.level:8}] score={r.score:2}  {r.title}  asset={r.asset}  threat={r.threat}  owner={r.owner or '-'}  {r.framework}")
    elif args.cmd=="export":
        with open(args.csv_file,"w",newline="") as f:
            w=csv.writer(f); w.writerow(["id","title","asset","threat","likelihood","impact","score","level","owner","control","framework"])
            for r in risks: w.writerow([r.id,r.title,r.asset,r.threat,r.likelihood,r.impact,r.score,r.level,r.owner,r.control,r.framework])
        print(f"Exported {len(risks)} risks to {args.csv_file}")
    elif args.cmd=="summary":
        counts={k:0 for k in ["Critical","High","Medium","Low"]}
        for r in risks: counts[r.level]+=1
        print(json.dumps(counts,indent=2))

if __name__=="__main__":
    main()
