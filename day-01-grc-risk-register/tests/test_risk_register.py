import json, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from risk_register import Risk, main

def test_score_and_level():
    assert Risk(1,"t","a","th",5,5).score==25
    assert Risk(1,"t","a","th",5,5).level=="Critical"
    assert Risk(1,"t","a","th",1,2).level=="Low"

def test_add_list_export(tmp_path,capsys):
    data=tmp_path/"risks.json"; out=tmp_path/"risks.csv"
    main(["--file",str(data),"add","Weak passwords","VPN","Credential stuffing","--likelihood","4","--impact","5","--owner","IT","--framework","ISO 27001 A.5.17"])
    main(["--file",str(data),"list"])
    assert "score=20" in capsys.readouterr().out
    main(["--file",str(data),"export",str(out)])
    assert "Weak passwords" in out.read_text()
    assert json.loads(data.read_text())[0]["title"]=="Weak passwords"
