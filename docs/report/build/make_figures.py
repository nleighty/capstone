# Figures for the final report (run with a Python that has matplotlib + Pillow).
# Crops Figures 1-2 from the deck's slide renders (docs/presentation/build/render.sh output) and draws
# Figures 3-4 from attacker-pipeline/metrics/comparison.json in the deck's colors. Paths are as used
# on 2026-12-14; adjust SL (slide PNG folder) and the output folder 'fig/' as needed.
import json, sys
from PIL import Image
import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
SL='/mnt/c/Users/nicleighty2/AppData/Local/Temp/capr/slides/'
Image.open(SL+'slide-03.png').crop((95,272,2305,1100)).save('fig/fig_arch.png')
Image.open(SL+'slide-05.png').crop((100,272,2335,1090)).save('fig/fig_cycle.png')
c=json.load(open('/home/nicle/capstone/attacker-pipeline/metrics/comparison.json'))
G={g['name'][0]:g for g in c['groups']}
GRAY,PURP,PINK='#6b6b6b','#4b1f7a','#e5126f'
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':8})
fig,ax=plt.subplots(figsize=(3.4,2.5),dpi=300)
x=[1,2,3,4,5]
for k,col,ls,lab,off in [('A',GRAY,'--','A: fixed attacker, CRS only',-0.06),('B',PURP,'-','B: fixed attacker + agent',0),('C',PINK,'-','C: adaptive attacker + agent',0.06)]:
    pw=G[k]['per_wave_bypass_rate']; m=[w['mean']*100 for w in pw]; s=[w['sd']*100 for w in pw]
    ax.errorbar([i+off for i in x],m,yerr=s,color=col,ls=ls,marker='o',ms=3.5,lw=1.4,capsize=2,elinewidth=0.8,label=lab)
ax.set_xticks(x); ax.set_xticklabels(['Wave %d'%i for i in x]); ax.set_ylim(0,35); ax.set_ylabel('Bypass rate (%)')
ax.yaxis.grid(True,color='#dddddd',lw=0.6); ax.set_axisbelow(True)
for sp in ['top','right']: ax.spines[sp].set_visible(False)
ax.legend(loc='upper center',bbox_to_anchor=(0.5,-0.13),ncol=1,frameon=False,fontsize=7.5)
fig.tight_layout(); fig.savefig('fig/fig_waves.png'); plt.close(fig)
# per-trial MTTM and RGI dot plots
fig,(a1,a2)=plt.subplots(1,2,figsize=(3.4,2.1),dpi=300)
import random; random.seed(1)
for ax,metric,scale,lab in [(a1,'mttm_seconds',1,'MTTM (s)'),(a2,'rgi',100,'RGI (%)')]:
    for i,(k,col) in enumerate([('B',PURP),('C',PINK)]):
        v=[z*scale for z in G[k]['values'][metric] if z is not None]
        ax.scatter([i+random.uniform(-0.12,0.12) for _ in v],v,color=col,s=10,alpha=0.85)
        mu=sum(v)/len(v); ax.hlines(mu,i-0.25,i+0.25,color='black',lw=1.2)
    ax.set_xticks([0,1]); ax.set_xticklabels(['B','C']); ax.set_xlim(-0.6,1.6); ax.set_title(lab,fontsize=8)
    ax.yaxis.grid(True,color='#dddddd',lw=0.6); ax.set_axisbelow(True)
    for sp in ['top','right']: ax.spines[sp].set_visible(False)
a1.set_ylim(60,180); a2.set_ylim(40,100)
fig.tight_layout(); fig.savefig('fig/fig_mttm_rgi.png'); plt.close(fig)
for k in 'BC': print(k,len([z for z in G[k]['values']['mttm_seconds'] if z is not None]))
# Header logo: the UWW template's logo is white-on-transparent (for the purple slide footer);
# recolor it Warhawk purple for the report's white page header.
im = Image.open('uww_logo_white.png').convert('RGBA'); a = im.split()[3]
p = Image.new('RGBA', im.size, (0x4B, 0x1F, 0x7A, 255)); p.putalpha(a); p.crop(a.getbbox()).save('fig/uww_logo_purple.png')
