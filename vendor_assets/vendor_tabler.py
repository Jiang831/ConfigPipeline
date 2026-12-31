#!/usr/bin/env python3
"""Vendor the exact Tabler Core version from its official npm distribution.

Docker builds use this script once, so web UI runtime never makes CDN requests.
No third-party charting plugins (including ApexCharts) are included.
"""
import argparse, io, os, tarfile, urllib.request, hashlib, pathlib

BASE='https://registry.npmjs.org/@tabler/core/-/core-{version}.tgz'
MIRRORS=[
  'https://registry.npmjs.org/@tabler/core/-/core-{version}.tgz',
  'https://registry.npmmirror.com/@tabler/core/-/core-{version}.tgz',
]
WANTED={
  'package/dist/css/tabler.min.css':'tabler.min.css',
  'package/dist/js/tabler.min.js':'tabler.min.js',
}
def extract_tarball(data:bytes,output:pathlib.Path,version:str):
  output.mkdir(parents=True,exist_ok=True)
  staged={}
  with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as tar:
    for entry in tar:
      if not entry.isfile():continue
      if entry.name in WANTED or entry.name in ('package/LICENSE','package/LICENSE.md'):
        raw=tar.extractfile(entry).read()
        if entry.name in WANTED:
          if len(raw)<5000:raise ValueError(f'Tabler asset unexpectedly small: {entry.name}')
          staged[WANTED[entry.name]]=raw
        else:staged['TABLER_LICENSE.txt']=raw
  for required in WANTED.values():
    if required not in staged:raise ValueError('Missing official asset '+required)
  if b'--tblr-' not in staged['tabler.min.css']:
    raise ValueError('CSS file does not look like Tabler core')
  for name,data in staged.items():
    tmp=output/(name+'.tmp')
    tmp.write_bytes(data);os.replace(tmp,output/name)
  (output/'TABLER_VERSION.txt').write_text(version+'\n',encoding='utf8')
  return {key:hashlib.sha256(data).hexdigest() for key,data in staged.items()}
def download(version:str):
  errors=[]
  for fmt in MIRRORS:
    url=fmt.format(version=version)
    try:
      req=urllib.request.Request(url,headers={'User-Agent':'NodeQuality-Tabler-Vendor/1.0'})
      with urllib.request.urlopen(req,timeout=40) as resp:
        data=resp.read(15_000_000)
      if not 10000<len(data)<15_000_000:raise ValueError('Invalid tarball size')
      return data
    except Exception as e: errors.append(f'{url}: {type(e).__name__}: {e}')
  raise RuntimeError('Unable to download pinned official Tabler tarball: '+'; '.join(errors))
def main():
  parser=argparse.ArgumentParser()
  parser.add_argument('--output',default='app/static')
  parser.add_argument('--version',default='1.6.0')
  args=parser.parse_args()
  info=extract_tarball(download(args.version),pathlib.Path(args.output),args.version)
  print('Tabler Core '+args.version+' installed locally:')
  for name,digest in info.items():print(f'  {name} sha256={digest}')
if __name__=='__main__':main()
