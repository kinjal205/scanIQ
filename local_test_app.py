"""Intentionally vulnerable SQLi practice target. Bind to localhost only; never expose publicly."""
from flask import Flask, request, render_template_string
import sqlite3
from pathlib import Path

app=Flask(__name__)
DB=Path(__file__).with_name("training_demo.db")
def init_db():
    with sqlite3.connect(DB) as c:
        c.execute("CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, category TEXT)")
        if c.execute("SELECT COUNT(*) FROM products").fetchone()[0]==0:
            c.executemany("INSERT INTO products(name,category) VALUES (?,?)",
                          [("Notebook","stationery"),("Pen","stationery"),("Cup","home")])
@app.route("/")
def home():
    return '<h2>ScanIQ local SQLi practice target</h2><p>Intentionally vulnerable training endpoint:</p><a href="/product?id=1">/product?id=1</a>'
@app.route("/product")
def product():
    item=request.args.get("id","1")
    # INTENTIONALLY unsafe string concatenation for local educational testing only.
    query="SELECT id,name,category FROM products WHERE id = "+item
    try:
        with sqlite3.connect(DB) as c:
            rows=c.execute(query).fetchall()
        return render_template_string("<h2>Product results</h2>{% for r in rows %}<p>{{r}}</p>{% endfor %}",rows=rows)
    except Exception as e:
        return "<h2>Database query error</h2><pre>"+str(e)+"</pre>",500
@app.route("/secure-product")
def secure_product():
    item=request.args.get("id","1")
    try:
        with sqlite3.connect(DB) as c:
            rows=c.execute("SELECT id,name,category FROM products WHERE id = ?",(item,)).fetchall()
        return render_template_string("<h2>Secure product results</h2>{% for r in rows %}<p>{{r}}</p>{% endfor %}",rows=rows)
    except Exception:
        return "Request error",400
if __name__=="__main__":
    init_db()
    app.run(host="127.0.0.1",port=5001,debug=False)
