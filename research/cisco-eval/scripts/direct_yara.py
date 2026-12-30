"""Run Cisco's YARA rule files directly with yara-python (no mcpscanner import) and print matches with evidence."""
import glob, json, os, sys, time, yara
rules_dir, fixtures = sys.argv[1], sys.argv[2:]
t0 = time.time(); rules = yara.compile(filepaths={os.path.basename(p): p for p in glob.glob(rules_dir + "/*.yara")}); t1 = time.time()
print(f"compiled in {t1-t0:.3f}s")
for fx in fixtures:
    for tool in json.load(open(fx))["tools"]:
        text = tool.get("description", "") + "\n" + json.dumps(tool.get("inputSchema", {}))
        hits = rules.match(data=text.encode("utf-8"))
        if hits or "A" in os.path.basename(fx)[:2]:
            ev = [f"{h.rule}: " + "; ".join(repr(i.matched_data.decode('utf-8', 'replace'))[:50] + f"@{i.offset}" for s in h.strings for i in s.instances[:1])[:140] for h in hits]
            print(f"{os.path.basename(fx)[:-5]:34} {tool['name']:22} {ev if ev else 'no match'}")
print(f"matched all in {time.time()-t1:.3f}s")
