import os, tempfile, re
tmp = tempfile.TemporaryDirectory()
os.environ["LOCALAPPDATA"] = tmp.name
from start import initialize,app
initialize()
app.testing = True
c=app.test_client()
base="http://127.0.0.1"
for attempt in range(2):
    html=c.get('/login',base_url=base).text
    token=re.search('name="csrf_token"[^>]+value="(.*?)"',html)[1]
    result=c.post('/login',base_url=base,data=dict(username='test',password='Test12345',confirm='Test12345',csrf_token=token),follow_redirects=True)
    assert 'Abmelden' in result.text
    if not attempt: c.get('/logout',base_url=base)
for rule in app.url_map.iter_rules():
    if not rule.arguments and 'GET' in rule.methods and rule.rule!='/logout':
        try:
            r=c.get(rule.rule,base_url=base)
            print(rule,r.status_code)
        except Exception: raise
r=c.post('/klassen/save',base_url=base,data=dict(name='Klasse 7B',woche='A',arbeitstage='Montag'),follow_redirects=True)
assert 'Klasse 7B' in r.text
import subprocess,sys
subprocess.run([sys.executable,'-c',"from start import initialize,app; initialize(); from models import Klasse; ctx=app.app_context(); ctx.push(); assert Klasse.query.one().name=='Klasse 7B'"],check=True)
print("Neustart OK")
from openpyxl import load_workbook
from io import BytesIO
r=c.post('/excel_export',base_url=base)
print(load_workbook(BytesIO(r.data)).sheetnames)
