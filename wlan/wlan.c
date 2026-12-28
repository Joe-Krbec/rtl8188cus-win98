/* WLAN.EXE - WLAN client for Windows 98: scan, WPA2-PSK, reconnect. Needs WinPcap 3.1. */
typedef unsigned long D; typedef unsigned char B; typedef void *H; typedef long L;
#define W __declspec(dllimport)
#define A __stdcall
W H A LoadLibraryA(const char*); W void* A GetProcAddress(H,const char*); W H A GetModuleHandleA(const char*);
W void A ExitProcess(D); W void A Sleep(D); W D A GetLastError(void);
W H A CreateFileA(const char*,D,D,void*,D,D,H); W int A WriteFile(H,const void*,D,D*,void*); W int A CloseHandle(H); W int A FlushFileBuffers(H);
W int A lstrlenA(const char*); W int A lstrcmpA(const char*,const char*); W char* A lstrcpyA(char*,const char*); W char* A lstrcatA(char*,const char*);
W int __cdecl wsprintfA(char*,const char*,...);
typedef struct{D st;void*pr;int a,b;H i,ic,cu,br;const char*mn,*cn;}WC; typedef struct{H h;D m,w;L l;D t;L x,y;}MSG;
W short A RegisterClassA(WC*); W H A CreateWindowExA(D,const char*,const char*,D,int,int,int,int,H,H,H,void*);
W int A GetMessageA(MSG*,H,D,D); W int A TranslateMessage(MSG*); W L A DispatchMessageA(MSG*); W int A IsDialogMessageA(H,MSG*);
W L A DefWindowProcA(H,D,D,L); W void A PostQuitMessage(int); W L A SendMessageA(H,D,D,L); W int A SetWindowTextA(H,const char*);
W int A UpdateWindow(H); W int A EnableWindow(H,int); W H A LoadCursorA(H,const char*); W H A SetCursor(H); W H A GetStockObject(int);
W int A PostMessageA(H,D,D,L); W int A GetWindowTextA(H,char*,int); W int A ShowWindow(H,int); W char* A GetCommandLineA(void); W H A SetFocus(H);
W H A CreateThread(void*,D,void*,void*,D,D*); W D A GetTickCount(void); W int A ReadFile(H,void*,D,D*,void*); W int A DeleteFileA(const char*);
W int A QueryPerformanceCounter(void*); W D A WaitForSingleObject(H,D);
#include "wpa2.h"
void*__cdecl memset(void*p,int c,unsigned n){B*q=p;while(n--)*(volatile B*)q++=(B)c;return p;}
void*__cdecl memcpy(void*p,const void*s,unsigned n){B*q=p;const B*r=s;while(n--)*(volatile B*)q++=*r++;return p;}

#ifndef TRACE
#define TRACE 0
#endif
enum{SCAN=1,CONNECT=2,DISCONNECT=4,QUIT=8};
static void*(__cdecl*pOpen)(char*); static void(__cdecl*pClose)(void*); static u8(__cdecl*pReq)(void*,B,void*); static u8(__cdecl*pNames)(char*,D*);
static u8(__cdecl*pBuff)(void*,int); static u8(__cdecl*pTime)(void*,int); static u8(__cdecl*pBpf)(void*,void*);
static u8(__cdecl*pSend)(void*,void*,B); static u8(__cdecl*pRecv)(void*,void*,B); static void*(__cdecl*pAlloc)(void); static void(__cdecl*pInit)(void*,void*,D);
static struct{D oid,len;B d[65536];}o; static struct{D len;B s[32];}ssid;
typedef struct{D len;B s[32];int sec;}NET; static NET nets[64]; static int nnets;
static void*ad,*rp,*sp; static H lb,sh,st,bt,bc,bd,pw,ck,lg,win,th; static char names[8192]; static B rbuf[65536],sbuf[600]; static WPA wpa; static B pmk[32];
static volatile D cmd; static D want,online; static char state[160];
static D g(const B*p){return p[0]|p[1]<<8|p[2]<<16|(D)p[3]<<24;}
static void put(B*p,D v){p[0]=(B)v;p[1]=(B)(v>>8);p[2]=(B)(v>>16);p[3]=(B)(v>>24);}
static void logs(const char*s){D n;if(lg!=(H)-1){WriteFile(lg,s,lstrlenA(s),&n,0);WriteFile(lg,"\r\n",2,&n,0);FlushFileBuffers(lg);}}
static int req(int set,D oid,D len){int r;char b[60];if(TRACE){wsprintfA(b,"> %d %08lX %lu",set,oid,len);logs(b);}o.oid=oid;o.len=len;r=pReq(ad,(B)set,&o);if(TRACE){wsprintfA(b,"< %d %08lX",r,o.len);logs(b);}return r;}   /* on failure o.len holds the NDIS status */
static int set4(D oid,D v,const char*name){char b[100];int r;put(o.d,v);r=req(1,oid,4);if(!r){wsprintfA(b,"%s=%lu: %08lX",name,v,o.len);logs(b);}return r;}
static void status(const char*s){lstrcpyA(state,s);logs(s);PostMessageA(win,0x400,0,0);}

static int open_card(void){char b[200];D n=sizeof names-2;H m;char*p;
  static struct{unsigned short c;B t,f;D k;}f[4]={{0x28,0,0,12},{0x15,0,1,0x888e},{6,0,0,1600},{6,0,0,0}};static struct{D n;void*i;}prog;
  if(ad)return 1;
  if(!pOpen){m=LoadLibraryA("PACKET.DLL");if(!m){status("PACKET.DLL is missing (install WinPcap 3.1).");return 0;}
    pNames=GetProcAddress(m,"PacketGetAdapterNames");pClose=GetProcAddress(m,"PacketCloseAdapter");pReq=GetProcAddress(m,"PacketRequest");
    pBuff=GetProcAddress(m,"PacketSetBuff");pTime=GetProcAddress(m,"PacketSetReadTimeout");pBpf=GetProcAddress(m,"PacketSetBpf");
    pSend=GetProcAddress(m,"PacketSendPacket");pRecv=GetProcAddress(m,"PacketReceivePacket");pAlloc=GetProcAddress(m,"PacketAllocatePacket");
    pInit=GetProcAddress(m,"PacketInitPacket");
    if(!pNames||!pClose||!pReq||!pBuff||!pTime||!pBpf||!pSend||!pRecv||!pAlloc||!pInit){status("Unsupported PACKET.DLL version.");return 0;}
    rp=pAlloc();sp=pAlloc();pOpen=GetProcAddress(m,"PacketOpenAdapter");if(!pOpen||!rp||!sp)return 0;}
  memset(names,0,sizeof names);
  if(!pNames(names,&n)){status("No network adapters found.");return 0;}
  for(p=names;*p;p+=lstrlenA(p)+1){
    ad=pOpen(p);if(!ad)continue;
    memset(o.d,0,64);
    if(req(0,0x0D010108,4)&&req(0,0x01010102,6)){
      cp(wpa.spa,o.d,6);wsprintfA(b,"Adapter %s",p);logs(b);
      prog.n=4;prog.i=f;
      if(!pBuff(ad,65536)||!pBpf(ad,&prog)||!pTime(ad,-1)){status("Cannot set up receiving.");pClose(ad);ad=0;return 0;}
      set4(0x0001010E,7,"Filter");return 1;}
    pClose(ad);ad=0;}
  status("No wireless adapter found. Is it plugged in?");return 0;}

static const char*security(const B*e,D n,D priv){int w1=0,w2=0,w3=0;D i=12;
  while(i+2<=n&&i+2+e[i+1]<=n){const B*v=e+i+2;D l=e[i+1];
    if(e[i]==0xdd&&l>=4&&v[0]==0&&v[1]==0x50&&v[2]==0xf2&&v[3]==1)w1=1;
    if(e[i]==0x30&&l>=8){D q=6,c;c=v[q]|v[q+1]<<8;q+=2+4*c;
      if(q+2<=l){c=v[q]|v[q+1]<<8;q+=2;while(c--&&q+4<=l){if(v[q+3]==8)w3=1;else w2=1;q+=4;}}else w2=1;}
    i+=2+l;}
  if(w3&&w2)return"WPA2/WPA3";if(w3)return"WPA3";if(w2&&w1)return"WPA/WPA2";if(w2)return"WPA2";if(w1)return"WPA";
  return priv?"WEP":"open";}

static int list(void){char b[200],s[40];D k,c,p,n;int i;
  memset(o.d,0,4096);if(!req(0,0x0D010217,65000)){wsprintfA(b,"Network list: error %08lX",o.len);status(b);return -1;}
  c=g(o.d);n=o.len;if(n>65000)n=65000;SendMessageA(lb,0x184,0,0);nnets=0;
  for(k=0,p=4;k<c&&p+116<=n&&nnets<64;k++){const B*e=o.d+p;D l=g(e),sl=g(e+12),ie=g(e+112),f=g(e+72)/1000,ch;const char*z;
    if(l<116||l>n-p)break;if(sl>32)sl=32;if(ie>l-116)ie=l-116;
    for(i=0;i<(int)sl;i++)s[i]=e[16+i]<32?'?':e[16+i];s[sl]=0;if(!sl||!e[16])lstrcpyA(s,"(hidden)");
    ch=f==2484?14:f>=5000?(f-5000)/5:f>=2412?(f-2407)/5:0;z=security(e+116,ie,g(e+48));
    nets[nnets].len=sl;cp(nets[nnets].s,e+16,32);nets[nnets].sec=!lstrcmpA(z,"open")?0:z[0]=='W'&&z[3]=='2'||!lstrcmpA(z,"WPA/WPA2")?2:1;nnets++;
    wsprintfA(b,"%s\t%ld dBm\t%lu\t%s",s,(L)g(e+52),ch,z);SendMessageA(lb,0x180,0,(L)b);p+=l;}
  return nnets;}

static void scan(void){char b[100];int i,n=0;
  if(online){status("Disconnect before scanning.");return;}
  status("Scanning ...");if(!open_card())return;
  if(!set4(0x0D01011A,0,"Scan"))logs("Scan not started");
  for(i=0;i<3&&!(cmd&QUIT);i++){Sleep(1500);n=list();if(n<0)return;}
  wsprintfA(b,"%d networks found.",n);status(b);}

static void request_ie(void){static const B def[22]={0x30,20,1,0,0,15,0xac,4,1,0,0,15,0xac,4,1,0,0,15,0xac,2,0,0};D n,q,i;
  cp(wpa.ie,def,22);wpa.ielen=22;memset(o.d,0,2048);
  if(!req(0,0x0D01011F,2048)){logs("No association info, using default IE");return;}
  n=g(o.d+16);q=g(o.d+20);if(q>2048||n>2048-q)return;
  for(i=0;i+2<=n&&i+2+o.d[q+i+1]<=n;i+=2+o.d[q+i+1])if(o.d[q+i]==0x30&&o.d[q+i+1]<=62){wpa.ielen=2+o.d[q+i+1];cp(wpa.ie,o.d+q+i,wpa.ielen);return;}
  logs("No RSN IE in request, using default IE");}

static int add_key(D idx,const B*mac,const B*rsc,const B*key,D n){char b[80];int r;memset(o.d,0,80);
  put(o.d,32+n);put(o.d+4,idx);put(o.d+8,n);cp(o.d+12,mac,6);if(rsc)cp(o.d+24,rsc,8);cp(o.d+32,key,n);
  if(n==32){cp(o.d+48,key+24,8);cp(o.d+56,key+16,8);}
  r=req(1,0x0D01011D,32+n);wsprintfA(b,"Key %08lX: %s %08lX",idx,r?"ok":"error",r?0:o.len);zero(o.d,80);logs(b);return r;}

static void associate(void){D i;
  cp(wpa.pmk,pmk,32);wpa.have_ptk=wpa.have_rep=wpa.tk_set=wpa.gtklen=0;online=0;
  set4(0x0D010108,1,"Infrastructure");set4(0x0D010118,7,"WPA2-PSK");set4(0x0D01011B,6,"AES");
  memset(o.d,0,36);put(o.d,ssid.len);for(i=0;i<ssid.len;i++)o.d[4+i]=ssid.s[i];
  if(!req(1,0x0D010102,36)){char b[80];wsprintfA(b,"Connect: error %08lX",o.len);logs(b);}}

static void renew(void){static B info[16384],ifs[8192];D n=sizeof info,m=sizeof ifs,i,x=0;char b[100];B*p;H l=LoadLibraryA("IPHLPAPI.DLL");
  D(A*ga)(void*,D*);D(A*gi)(void*,D*);D(A*rn)(void*);D(A*rl)(void*);if(!l)return;
  ga=GetProcAddress(l,"GetAdaptersInfo");gi=GetProcAddress(l,"GetInterfaceInfo");rn=GetProcAddress(l,"IpRenewAddress");rl=GetProcAddress(l,"IpReleaseAddress");
  if(!ga||!gi||!rn||!rl||ga(info,&n)||gi(ifs,&m)){logs("Address: no information");return;}
  for(p=info;p;p=(B*)g(p))if(g(p+400)==6&&!diff(p+404,wpa.spa,6))x=g(p+412);
  for(i=0;x&&i<g(ifs)&&i<30;i++){B*q=ifs+4+260*i;if(g(q)==x){D a=rl(q),c=rn(q);wsprintfA(b,"Address renew: %lu/%lu",a,c);logs(b);return;}}
  logs("Address: adapter not found");}
static D A renew_thread(void*x){(void)x;renew();return 0;}

static void random32(B*r){static B pool[20];static D(A*rnd)(D,D,B*);static D prov;static int init;SHA s;D t,q[2];int i;
  if(!init){int(A*acq)(D*,const char*,const char*,D,D);H m=LoadLibraryA("ADVAPI32.DLL");init=1;
    acq=GetProcAddress(m,"CryptAcquireContextA");rnd=GetProcAddress(m,"CryptGenRandom");if(!acq||!acq(&prov,0,0,1,0xF0000000))rnd=0;
    if(!rnd)logs("No CryptoAPI random source");}
  memset(r,0,32);if(rnd)rnd(prov,32,r);
  for(i=0;i<2;i++){sha_init(&s);sha_add(&s,pool,20);sha_add(&s,r,32);t=GetTickCount();sha_add(&s,&t,4);QueryPerformanceCounter(q);sha_add(&s,q,8);
    __asm__ volatile("rdtsc":"=a"(q[0]),"=d"(q[1]));sha_add(&s,q,8);sha_add(&s,wpa.spa,6);sha_end(&s,pool);for(t=0;t<16;t++)r[16*i+t]^=pool[t];}}

#define T(s) do{if(TRACE)logs(s);}while(0)
static void receive(void){D n,p=0;static D k;int r;pInit(rp,rbuf,sizeof rbuf);if(k<400)T("r1");r=pRecv(ad,rp,1);if(k<400)T(r?"r2 ok":"r2 no");k++;if(!r)return;n=g((B*)rp+32);if(n){char b[60];wsprintfA(b,"Data %lu type %02X%02X",n,rbuf[(rbuf[16]|rbuf[17]<<8)+12],rbuf[(rbuf[16]|rbuf[17]<<8)+13]);T(b);}
  while(p+18<n&&n<=sizeof rbuf){D c=g(rbuf+p+8),h=rbuf[p+16]|rbuf[p+17]<<8;B r[32];u32 l;D a;const B*f=rbuf+p+h;char b[80];
    if(h<18||c>n||p+h+c>n)break;
    if(want&&c>=14){T("z1");random32(r);T("z2");request_ie();a=wpa_rx(&wpa,f,c,r,sbuf,&l);
      wsprintfA(b,"EAPOL %lu bytes -> %lu",c,a);logs(b);
      if(a&WPA_SEND){pInit(sp,sbuf,l);if(!pSend(ad,sp,1))logs("Send failed");}
      if(a&WPA_SET_TK){Sleep(30);if(add_key(0xC0000000,wpa.aa,0,wpa.ptk+32,16))online=1;}
      if(a&WPA_SET_GTK)add_key(0x20000000|wpa.gtkidx,(const B*)"\xff\xff\xff\xff\xff\xff",wpa.rsc,wpa.gtk,wpa.gtklen);
      if(a&WPA_BAD_MIC)status("Invalid response from router.");
      if(a&WPA_SET_TK&&online){D t;status("Connected.");CloseHandle(CreateThread(0,0,renew_thread,0,0,&t));}}
    p+=(h+c+3)&~3UL;}}

static D A worker(void*x){D last=0,poll=0,dbg=0,down=0,tries=0,t;(void)x;
  for(;;){
    if(cmd&QUIT)break;
    if(cmd&SCAN){scan();cmd&=~SCAN;PostMessageA(win,0x401,0,0);}
    if(cmd&DISCONNECT){cmd&=~DISCONNECT;want=online=0;if(ad)req(1,0x0D010115,0);status("Disconnected.");}
    if(cmd&CONNECT){cmd&=~CONNECT;if(open_card()){want=1;tries=0;down=0;associate();last=GetTickCount();status("Connecting ...");}else{Sleep(3000);if(want)cmd|=CONNECT;}}
    if(ad&&want){receive();t=GetTickCount();
      if(TRACE&&t-dbg>1500){static const D q[]={0x00010114,0x0D010101,0x00020102,0x00020104,0x0001010E};char b[120];D i;dbg=t;
        for(i=0;i<5;i++){int r;memset(o.d,0,8);r=req(0,q[i],q[i]==0x0D010101?6:4);wsprintfA(b,"S %08lX %d %08lX %08lX",q[i],r,g(o.d)&0xffffff,o.len);logs(b);}}
      if(t-poll>1000){poll=t;memset(o.d,0,4);
        if(online&&req(0,0x00010114,4)){if(g(o.d)){if(++down>3){status("Connection lost, reconnecting ...");associate();last=t;down=0;}}else down=0;}
        if(!online&&t-last>12000){last=t;if(++tries==2)status("Not connected yet. Is the password correct?");associate();}}}
    Sleep(ad&&want?25:100);}
  if(ad){if(want)req(1,0x0D010115,0);pClose(ad);ad=0;}zero(&wpa,sizeof wpa);return 0;}

#define INI "C:\\WLAN\\WLAN.KEY"
static int load(void){B b[68];D n=0;H f=CreateFileA(INI,0x80000000,1,0,3,0x80,0);if(f==(H)-1)return 0;ReadFile(f,b,68,&n,0);CloseHandle(f);
  if(n!=68||g(b)>32||!g(b))return 0;cp(&ssid,b,36);cp(pmk,b+36,32);zero(b,68);return 1;}
static void save(int on){D n;H f;if(!on){DeleteFileA(INI);return;}f=CreateFileA(INI,0x40000000,0,0,2,0x80,0);if(f==(H)-1)return;WriteFile(f,&ssid,36,&n,0);WriteFile(f,pmk,32,&n,0);CloseHandle(f);}

static void connect(void){char p[72];int i=(int)SendMessageA(lb,0x188,0,0),n;
  if(i<0||i>=nnets){SetWindowTextA(st,"Select a network first.");return;}
  if(nets[i].sec!=2||!nets[i].len||!nets[i].s[0]){SetWindowTextA(st,"Only visible WPA2 networks are supported.");return;}
  n=GetWindowTextA(pw,p,sizeof p);if(n<8||n>63){SetWindowTextA(st,"The password must be 8 to 63 characters.");SetFocus(pw);return;}
  SetWindowTextA(st,"Calculating key ...");UpdateWindow(st);want=0;
  ssid.len=nets[i].len;cp(ssid.s,nets[i].s,32);wpa_pmk(p,n,ssid.s,ssid.len,pmk);zero(p,sizeof p);SetWindowTextA(pw,"");
  save((int)SendMessageA(ck,0xF0,0,0));cmd|=CONNECT;}

static L A wp(H h,D m,D w,L l){
  if(m==0x111&&!(w>>16))switch(w&0xffff){case 1:connect();return 0;case 2:return 0;
    case 3:if(!(cmd&SCAN)){EnableWindow(bt,0);cmd|=SCAN;}return 0;case 4:cmd|=DISCONNECT;return 0;
    case 5:SendMessageA(pw,0xCC,SendMessageA(sh,0xF0,0,0)?0:'*',0);SetFocus(pw);return 0;}
  if(m==0x400){SetWindowTextA(st,state);return 0;}
  if(m==0x401){EnableWindow(bt,1);return 0;}
  if(m==0x16&&w){cmd|=QUIT;WaitForSingleObject(th,5000);zero(pmk,32);return 0;}  /* Windows is shutting down: release the adapter first */
  if(m==2){PostQuitMessage(0);return 0;}
  return DefWindowProcA(h,m,w,l);}
void start(void){static WC c;MSG m;D t;H h,i=GetModuleHandleA(0),f=GetStockObject(17),v[10];static int tb[3]={130,175,200};int k,a=0;char*q=GetCommandLineA();
  while(*q)if(*q++=='/'&&(*q|32)=='a')a=1;
  lg=CreateFileA("C:\\WLAN\\WLAN.LOG",0x40000000,1,0,2,0x80,0);
  c.pr=wp;c.i=i;c.cu=LoadCursorA(0,(char*)32512);c.br=(H)16;c.cn="WLAN98";RegisterClassA(&c);
  win=h=CreateWindowExA(0,"WLAN98","Wireless LAN",0x00CA0000,60,60,480,350,0,0,i,0);
  v[0]=lb=CreateWindowExA(0x200,"LISTBOX","",0x50210080,10,34,452,180,h,(H)10,i,0);
  v[1]=st=CreateWindowExA(0,"STATIC","",0x50000000,10,10,452,18,h,(H)11,i,0);
  v[2]=CreateWindowExA(0,"STATIC","&Password:",0x50000000,10,228,60,18,h,(H)12,i,0);
  v[3]=pw=CreateWindowExA(0x200,"EDIT","",0x500100A0,74,224,240,22,h,(H)13,i,0);
  v[4]=ck=CreateWindowExA(0,"BUTTON","&Remember and connect when Windows starts",0x50010003,74,252,300,20,h,(H)14,i,0);
  v[5]=bc=CreateWindowExA(0,"BUTTON","&Connect",0x50010001,10,284,100,26,h,(H)1,i,0);
  v[6]=bd=CreateWindowExA(0,"BUTTON","&Disconnect",0x50010000,120,284,100,26,h,(H)4,i,0);
  v[7]=bt=CreateWindowExA(0,"BUTTON","&Scan",0x50010000,362,284,100,26,h,(H)3,i,0);
  v[8]=sh=CreateWindowExA(0,"BUTTON","S&how",0x50010003,324,226,80,20,h,(H)5,i,0);
  for(k=0;k<9;k++)SendMessageA(v[k],0x30,(D)f,1);SendMessageA(lb,0x192,3,(L)tb);SendMessageA(pw,0xC5,63,0);
  if(load()){SendMessageA(ck,0xF1,1,0);cmd=CONNECT;want=1;}else{a=0;cmd=SCAN;EnableWindow(bt,0);}
  ShowWindow(h,a?7:5);th=CreateThread(0,0,worker,0,0,&t);
  while(GetMessageA(&m,0,0,0)>0)if(!IsDialogMessageA(h,&m)){TranslateMessage(&m);DispatchMessageA(&m);}
  cmd|=QUIT;WaitForSingleObject(th,5000);zero(pmk,32);ExitProcess(0);}
