import re
from urllib.parse import unquote_plus
def dec(s):
    for _ in range(2):s=unquote_plus(s)
    return s
def parse_raw(req):
    head,_,body=req.replace("\r\n","\n").partition("\n\n");lines=head.split("\n");m=lines[0].split(" ")
    method=m[0];url=m[1] if len(m)>1 else "";url=re.sub(r"^https?://[^/]+","",url);ua=""
    for l in lines[1:]:
        if l.lower().startswith("user-agent:"):ua=l.split(":",1)[1].strip()
    path,_,q=url.partition("?");return method,path,q,body,ua
def text(method,path,query,body,ua,variant="full"):
    """what the model sees: decoded values. 'values' drops method/path/UA so only user-controlled strings count."""
    vals=dec(query)+" "+dec(body)
    if variant=="values":return vals
    return f"{method} {dec(path)} ? {vals} UA {ua[:80]}"
