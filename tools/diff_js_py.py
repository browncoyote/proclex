"""Differential test: the validator embedded in proclex.html (JS) must agree with proclex_core.py.

Usage:  python3 tools/diff_js_py.py [samples]      (requires `node`; run from the project root)
Compares accept/reject, rendered directive text, and packed frame bytes on exhaustive 1-3 token
sequences plus random and grammar-biased longer ones. Exits non-zero on any mismatch.
"""
import itertools, json, os, random, re, shutil, subprocess, sys, tempfile

sys.path.insert(0, os.getcwd())
import proclex_core as p

N = int(sys.argv[1]) if len(sys.argv) > 1 else 100000
if not shutil.which("node"):
    sys.exit("node not found; cannot run JS side")
html = open("proclex.html").read()
js = html[html.index("const LEXICON"): html.index("async function computeMac")]
js += "\nmodule.exports={compileDirective,formatBranches,packFrame};\n"

alpha = [t for t in p.LEXICON.values() if t not in p.RESERVED_TOKENS]
frag = ["f", "l", "&", "-neg", "rpt", "<", ">", "wait", "cyk", "mora", "kish", "sig", "rx", "tx", "red", "green",
        "all", "self", "D1", "D2", "clr", "vec", "kael", "rst"]
rng = random.Random(7)
corpus = [list(c) for n in (1, 2, 3) for c in itertools.product(alpha, repeat=n)]
corpus += [[rng.choice(alpha) for _ in range(rng.randint(4, 11))] for _ in range(N)]
corpus += [[rng.choice(frag) for _ in range(rng.randint(3, 12))] for _ in range(N)]

res = []
for t in corpus:
    try:
        res.append(["ok", p.format_directive(t), p.pack_frame(t).hex()])
    except p.ProclexError as e:
        res.append(["err", str(e), ""])

with tempfile.TemporaryDirectory() as d:
    open(f"{d}/core.js", "w").write(js)
    json.dump({"corpus": corpus, "res": res}, open(f"{d}/corpus.json", "w"))
    open(f"{d}/run.js", "w").write(f"""
const {{compileDirective,formatBranches,packFrame}}=require('{d}/core.js');
const d=require('{d}/corpus.json'); let bad=[];
d.corpus.forEach((t,i)=>{{const py=d.res[i]; let o;
 try{{o=['ok',formatBranches(compileDirective(t)),Buffer.from(packFrame(t)).toString('hex')]}}catch(e){{o=['err','','']}}
 if(py[0]!==o[0]||(py[0]==='ok'&&(py[1]!==o[1]||py[2]!==o[2])))bad.push(t.join(' '));}});
console.log(JSON.stringify({{n:d.corpus.length,mismatches:bad.length,first:bad.slice(0,5)}}));""")
    out = json.loads(subprocess.check_output(["node", f"{d}/run.js"]))
print(out)
sys.exit(1 if out["mismatches"] else 0)
