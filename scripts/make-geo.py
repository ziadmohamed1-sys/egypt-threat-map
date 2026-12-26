#!/usr/bin/env python3
"""Turn the geoBoundaries EGY ADM1 geojson into the inline `const EGY` block
used by index.html. Run once; the output is pasted into the page so it stays
a single self-contained file.

  python3 scripts/make-geo.py egy_adm1.geojson > /tmp/egy_geo.js
"""
import json, math, sys

AR = {
 'Al Sharqia':'الشرقية','Alexandria':'الإسكندرية','Aswan':'أسوان','Asyut':'أسيوط','Beheira':'البحيرة',
 'Beni Suef':'بني سويف','Cairo':'القاهرة','Dakahlia':'الدقهلية','Damietta':'دمياط','Faiyum':'الفيوم',
 'Gharbiyya':'الغربية','Giza':'الجيزة','Ismailia':'الإسماعيلية','Kafr el-Sheikh':'كفر الشيخ','Luxor':'الأقصر',
 'Matrouh':'مطروح','Minya':'المنيا','Monufia':'المنوفية','New Valley':'الوادي الجديد','North Sinai':'شمال سيناء',
 'Port Said':'بورسعيد','Qalyubia':'القليوبية','Qena':'قنا','Red Sea':'البحر الأحمر','Sohag':'سوهاج',
 'South Sinai':'جنوب سيناء','Suez':'السويس'}

def simp(pts, tol):
    if len(pts) < 4: return pts
    def dp(p, i, j):
        if j <= i+1: return []
        x1,y1 = p[i]; x2,y2 = p[j]
        dx,dy = x2-x1, y2-y1
        L = math.hypot(dx,dy) or 1e-12
        best, idx = -1, -1
        for k in range(i+1, j):
            x,y = p[k]
            d = abs(dy*(x-x1) - dx*(y-y1))/L
            if d > best: best, idx = d, k
        if best > tol:
            return dp(p,i,idx) + [idx] + dp(p,idx,j)
        return []
    keep = [0] + dp(pts,0,len(pts)-1) + [len(pts)-1]
    return [pts[k] for k in sorted(set(keep))]

d = json.load(open(sys.argv[1]))
lon0, lon1, lat0, lat1 = 24.5, 37.0, 21.9, 31.8
k = math.cos(math.radians(26.8))
def P(x,y): return ((x-lon0)*k, (lat1-y))
def rings(f):
    g = f['geometry']
    polys = g['coordinates'] if g['type']=='MultiPolygon' else [g['coordinates']]
    for poly in polys:
        for ring in poly:
            yield ring
xs = [P(x,y)[0] for f in d['features'] for r in rings(f) for x,y in r]
ys = [P(x,y)[1] for f in d['features'] for r in rings(f) for x,y in r]
mx, Mx, my, My = min(xs), max(xs), min(ys), max(ys)
S = 1000/max(Mx-mx, My-my)
def Q(x,y):
    px,py = P(x,y); return ((px-mx)*S, (py-my)*S)

out = []
for f in d['features']:
    nm = f['properties']['shapeName'].replace(' Governorate','').replace(' Governate','')
    parts, best, bestarea, cx, cy = [], None, 0, 0, 0
    for ring in rings(f):
        pts = [(round(a,1), round(b,1)) for a,b in (Q(x,y) for x,y in ring)]
        if len(pts) > 1 and pts[0] == pts[-1]:
            pts = pts[:-1]          # rings are closed; a zero-length baseline kills the simplifier
        s = simp(pts, 0.45)
        if len(s) < 3: continue
        parts.append("M" + "L".join(f"{a:.1f} {b:.1f}" for a,b in s) + "Z")
        ar = ax = ay = 0
        for i in range(len(s)):
            x1,y1 = s[i]; x2,y2 = s[(i+1)%len(s)]
            cr = x1*y2 - x2*y1; ar += cr; ax += (x1+x2)*cr; ay += (y1+y2)*cr
        ar /= 2
        if abs(ar) > abs(bestarea):
            bestarea = ar
            if abs(ar) > 1e-9: cx, cy = ax/(6*ar), ay/(6*ar)
    out.append({'name':nm, 'name_ar':AR.get(nm,nm), 'd':''.join(parts), 'cx':round(cx,1), 'cy':round(cy,1)})

print("const EGY=" + json.dumps({'w':1000,'h':1000,'govs':out}, ensure_ascii=False) + ";")
