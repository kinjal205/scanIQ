"""
Dataset-based SQLi payload classifier evaluation.
Use only offline, labelled datasets. This evaluates payload classification, NOT live endpoint vulnerability discovery.
"""
import argparse, csv, json, pathlib, sys
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report

def load_csv(path, text_col=None, label_col=None):
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        reader=csv.DictReader(f)
        if not reader.fieldnames: raise ValueError(f"{path}: CSV header not found")
        fields=reader.fieldnames
        text_col=text_col or next((c for c in fields if c.lower() in ("payload","user_input","user_inputs","request","query","full_query","sql","text","data")),None)
        label_col=label_col or next((c for c in fields if c.lower() in ("label","class","target","is_sqli","attack")),None)
        if not text_col or not label_col:
            raise ValueError(f"{path}: could not detect text/label columns. columns={fields}; specify --text-col and --label-col")
        out=[]
        for row in reader:
            text=(row.get(text_col) or "").strip()
            lab=str(row.get(label_col) or "").strip().lower()
            if not text: continue
            if lab in ("1","sqli","sql injection","malicious","attack","true","anomaly","anom"): y=1
            elif lab in ("0","normal","benign","safe","false","norm"): y=0
            else: continue
            out.append((text,y))
        return out

def main():
    p=argparse.ArgumentParser()
    p.add_argument("csv", nargs="+", help="CSV datasets to combine (include seed_smoke_test.csv or downloaded external datasets)")
    p.add_argument("--text-col");p.add_argument("--label-col")
    p.add_argument("--test-size",type=float,default=.25);p.add_argument("--seed",type=int,default=42)
    p.add_argument("--out",default="dataset_evaluation.json")
    a=p.parse_args()
    data=[]
    for name in a.csv:
        d=load_csv(name,a.text_col,a.label_col); print(f"Loaded {len(d):,} labeled rows from {name}");data+=d
    if len(data)<20 or len(set(y for _,y in data))<2: raise SystemExit("Need at least 20 rows and both labels.")
    X=[x for x,y in data];Y=[y for x,y in data]
    xtr,xte,ytr,yte=train_test_split(X,Y,test_size=a.test_size,random_state=a.seed,stratify=Y)
    model=Pipeline([("tfidf",TfidfVectorizer(analyzer="char",ngram_range=(2,5),min_df=1,max_features=250000)),
                    ("clf",LogisticRegression(max_iter=1000,class_weight="balanced"))])
    model.fit(xtr,ytr);pred=model.predict(xte)
    report={"task":"offline payload classification; not live web vulnerability detection",
      "total_rows":len(data),"train_rows":len(xtr),"test_rows":len(xte),
      "accuracy":accuracy_score(yte,pred),"precision":precision_score(yte,pred,zero_division=0),
      "recall":recall_score(yte,pred,zero_division=0),"f1":f1_score(yte,pred,zero_division=0),
      "confusion_matrix_tn_fp_fn_tp":confusion_matrix(yte,pred,labels=[0,1]).ravel().tolist(),
      "classification_report":classification_report(yte,pred,zero_division=0),
      "note":"Accuracy is measured on this dataset split. It does not establish 95% accuracy on real web applications or SQLi scanner findings."}
    pathlib.Path(a.out).write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps(report,indent=2));print(f"Saved metrics: {a.out}")
if __name__=="__main__": main()
