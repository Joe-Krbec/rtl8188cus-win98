/* WPA2-PSK supplicant core: key derivation, 4-way handshake, group rekey. No OS dependencies. */
typedef unsigned char u8; typedef unsigned int u32;
static void cp(void*d,const void*s,u32 n){u8*a=d;const u8*b=s;while(n--)*a++=*b++;}
static void zero(void*d,u32 n){volatile u8*a=d;while(n--)*a++=0;}
static int diff(const void*x,const void*y,u32 n){const u8*a=x,*b=y;while(n--){if(*a!=*b)return*a<*b?-1:1;a++;b++;}return 0;}

typedef struct{u32 h[5],n;u8 b[64];}SHA;
#define ROL(x,n) ((x)<<(n)|(x)>>(32-(n)))
static void sha_block(SHA*s,const u8*p){u32 w[80],a=s->h[0],b=s->h[1],c=s->h[2],d=s->h[3],e=s->h[4],t,i;
  for(i=0;i<16;i++,p+=4)w[i]=(u32)p[0]<<24|(u32)p[1]<<16|(u32)p[2]<<8|p[3];
  for(;i<80;i++){t=w[i-3]^w[i-8]^w[i-14]^w[i-16];w[i]=ROL(t,1);}
  for(i=0;i<80;i++){t=ROL(a,5)+e+w[i]+(i<20?((b&c)|(~b&d))+0x5A827999:i<40?(b^c^d)+0x6ED9EBA1:i<60?((b&c)|(b&d)|(c&d))+0x8F1BBCDC:(b^c^d)+0xCA62C1D6);
    e=d;d=c;c=ROL(b,30);b=a;a=t;}
  s->h[0]+=a;s->h[1]+=b;s->h[2]+=c;s->h[3]+=d;s->h[4]+=e;}
static void sha_init(SHA*s){s->h[0]=0x67452301;s->h[1]=0xEFCDAB89;s->h[2]=0x98BADCFE;s->h[3]=0x10325476;s->h[4]=0xC3D2E1F0;s->n=0;}
static void sha_add(SHA*s,const void*d,u32 n){const u8*p=d;while(n--){s->b[s->n++&63]=*p++;if(!(s->n&63))sha_block(s,s->b);}}
static void sha_end(SHA*s,u8*o){u32 n=s->n,i;u8 c=0x80,z=0,l[8]={0,0,0,(u8)(n>>29),(u8)(n>>21),(u8)(n>>13),(u8)(n>>5),(u8)(n<<3)};
  sha_add(s,&c,1);while((s->n&63)!=56)sha_add(s,&z,1);sha_add(s,l,8);
  for(i=0;i<20;i++)o[i]=(u8)(s->h[i>>2]>>(24-8*(i&3)));}

typedef struct{SHA i,o;}HMAC;
static void hmac_key(HMAC*h,const u8*k,u32 n){u8 a[64],t[20];u32 i;
  if(n>64){SHA s;sha_init(&s);sha_add(&s,k,n);sha_end(&s,t);k=t;n=20;}
  for(i=0;i<64;i++)a[i]=(i<n?k[i]:0)^0x36;sha_init(&h->i);sha_add(&h->i,a,64);
  for(i=0;i<64;i++)a[i]^=0x36^0x5c;sha_init(&h->o);sha_add(&h->o,a,64);}
static void hmac_run(const HMAC*h,const void*d,u32 n,const void*e,u32 m,u8*o){SHA s=h->i;u8 t[20];
  sha_add(&s,d,n);if(m)sha_add(&s,e,m);sha_end(&s,t);s=h->o;sha_add(&s,t,20);sha_end(&s,o);}

static void wpa_pmk(const char*pass,u32 pl,const u8*ssid,u32 sl,u8*pmk){HMAC h;u32 b,i,j;u8 u[20],t[20],c[4]={0,0,0,0};
  hmac_key(&h,(const u8*)pass,pl);
  for(b=1;b<=2;b++){c[3]=(u8)b;hmac_run(&h,ssid,sl,c,4,u);cp(t,u,20);
    for(i=1;i<4096;i++){hmac_run(&h,u,20,0,0,u);for(j=0;j<20;j++)t[j]^=u[j];}
    cp(pmk+(b-1)*20,t,b==1?20:12);}}

static u8 sb[256],ib[256];
static u8 xt(u8 a){return(u8)(a<<1^(a&0x80?0x1b:0));}
static u8 mul(u8 a,u8 b){u8 r=0;while(b){if(b&1)r^=a;a=xt(a);b>>=1;}return r;}
static void aes_tables(void){u32 i,j;u8 p,x;if(ib[0x63]==0&&sb[0])return;
  for(i=0;i<256;i++){p=0;if(i)for(j=1;j<256;j++)if(mul((u8)i,(u8)j)==1){p=(u8)j;break;}
    x=p;for(j=0;j<4;j++){p=(u8)(p<<1|p>>7);x^=p;}sb[i]=x^0x63;}
  for(i=0;i<256;i++)ib[sb[i]]=(u8)i;}
static void aes_expand(const u8*k,u8*w){u32 i;u8 t[4],r=1,x;cp(w,k,16);
  for(i=16;i<176;i+=4){cp(t,w+i-4,4);if(!(i&15)){x=t[0];t[0]=sb[t[1]]^r;t[1]=sb[t[2]];t[2]=sb[t[3]];t[3]=sb[x];r=xt(r);}
    for(x=0;x<4;x++)w[i+x]=w[i-16+x]^t[x];}}
static void aes_dec(const u8*w,u8*s){int r,i,c;u8 t[16];
  for(i=0;i<16;i++)s[i]^=w[160+i];
  for(r=9;r>=0;r--){for(c=0;c<4;c++)for(i=0;i<4;i++)t[((c+i)&3)*4+i]=ib[s[c*4+i]];
    for(i=0;i<16;i++)t[i]^=w[r*16+i];
    if(r)for(c=0;c<16;c+=4){u8*a=t+c;s[c]=mul(a[0],14)^mul(a[1],11)^mul(a[2],13)^mul(a[3],9);s[c+1]=mul(a[0],9)^mul(a[1],14)^mul(a[2],11)^mul(a[3],13);
      s[c+2]=mul(a[0],13)^mul(a[1],9)^mul(a[2],14)^mul(a[3],11);s[c+3]=mul(a[0],11)^mul(a[1],13)^mul(a[2],9)^mul(a[3],14);}
    else cp(s,t,16);}}
static int aes_unwrap(const u8*kek,const u8*c,u32 n,u8*o){u8 w[176],b[16];int i,j,m=(int)(n>>3)-1;u32 t;
  if(n<24||n&7)return 0;aes_tables();aes_expand(kek,w);cp(b,c,8);cp(o,c+8,n-8);
  for(j=5;j>=0;j--)for(i=m;i>0;i--){t=(u32)(m*j+i);b[7]^=(u8)t;b[6]^=(u8)(t>>8);cp(b+8,o+8*(i-1),8);aes_dec(w,b);cp(o+8*(i-1),b+8,8);}
  for(i=0;i<8;i++)if(b[i]!=0xa6)return 0;return 1;}

typedef struct{u8 pmk[32],spa[6],aa[6],snonce[32],anonce[32],ptk[48],rep[8],gtk[32],rsc[8],ie[64],last[48];
  u32 ielen,gtklen,gtkidx,have_ptk,have_rep,tk_set;}WPA;
#define WPA_SEND 1
#define WPA_SET_TK 2
#define WPA_SET_GTK 4
#define WPA_BAD_MIC 8
#define WPA_DONE 16
static void wpa_ptk(WPA*w){static const char L[]="Pairwise key expansion";u8 d[100],t[20];HMAC h;u32 i;int a=diff(w->aa,w->spa,6)<0,n=diff(w->anonce,w->snonce,32)<0;
  cp(d,L,23);cp(d+23,a?w->aa:w->spa,6);cp(d+29,a?w->spa:w->aa,6);cp(d+35,n?w->anonce:w->snonce,32);cp(d+67,n?w->snonce:w->anonce,32);
  hmac_key(&h,w->pmk,32);for(i=0;i<3;i++){d[99]=(u8)i;hmac_run(&h,d,100,0,0,t);cp(w->ptk+20*i,t,i<2?20:8);}}
static void mic(const WPA*w,const u8*e,u32 n,u8*o){HMAC h;u8 z[16]={0},t[20];SHA s;hmac_key(&h,w->ptk,16);s=h.i;
  sha_add(&s,e,81);sha_add(&s,z,16);sha_add(&s,e+97,n-97);sha_end(&s,t);s=h.o;sha_add(&s,t,20);sha_end(&s,t);cp(o,t,16);}
static u32 reply(const WPA*w,const u8*e,u32 info,const u8*nonce,const u8*kd,u32 kn,u8*o){u8*x=o+14;u32 n=99+kn;
  cp(o,w->aa,6);cp(o+6,w->spa,6);o[12]=0x88;o[13]=0x8e;zero(x,n);
  x[0]=1;x[1]=3;x[2]=(u8)((n-4)>>8);x[3]=(u8)(n-4);x[4]=2;x[5]=(u8)(info>>8);x[6]=(u8)info;cp(x+9,e+9,8);
  if(nonce)cp(x+17,nonce,32);x[97]=(u8)(kn>>8);x[98]=(u8)kn;cp(x+99,kd,kn);mic(w,x,n,x+81);return n+14;}

/* f/n: received Ethernet frame, rnd: 32 fresh random bytes, out: reply (at least 200 bytes) */
static u32 wpa_rx(WPA*w,const u8*f,u32 n,const u8*rnd,u8*out,u32*outlen){const u8*e=f+14;u8 m[16],kd[512];u32 info,len,kn,i,r=0;
  *outlen=0;if(n<14+99||f[12]!=0x88||f[13]!=0x8e||e[1]!=3||e[4]!=2||diff(f,w->spa,6))return 0;
  len=((u32)e[2]<<8|e[3])+4;kn=(u32)e[97]<<8|e[98];info=(u32)e[5]<<8|e[6];
  if(len>n-14||len<99||kn>len-99||(info&7)!=2||!(info&0x80)||info&0xC00)return 0;
  if((info&0x108)==8){                                             /* message 1 */
    if(w->have_rep&&!diff(f+6,w->aa,6)&&diff(e+9,w->rep,8)<=0)return 0;
    if(!w->have_ptk||diff(e+17,w->anonce,32)||diff(f+6,w->aa,6)){cp(w->aa,f+6,6);cp(w->anonce,e+17,32);cp(w->snonce,rnd,32);wpa_ptk(w);w->have_ptk=1;w->tk_set=0;}
    *outlen=reply(w,e,0x10a,w->snonce,w->ie,w->ielen,out);return WPA_SEND;}
  if(!(info&0x100)||!w->have_ptk||diff(f+6,w->aa,6))return 0;
  if(w->have_rep&&diff(e+9,w->rep,8)<=0)return 0;
  mic(w,e,len,m);if(diff(m,e+81,16))return WPA_BAD_MIC;
  if((info&8)&&diff(e+17,w->anonce,32))return 0;
  if(!(info&0x1000)||kn>sizeof kd||!aes_unwrap(w->ptk+16,e+99,kn,kd))return 0;
  cp(w->rep,e+9,8);w->have_rep=1;kn-=8;
  for(i=0;i+2<=kn&&kd[i]&&i+2+kd[i+1]<=kn;i+=2+kd[i+1])
    if(kd[i]==0xdd&&kd[i+1]>=6+5&&kd[i+2]==0&&kd[i+3]==0x0f&&kd[i+4]==0xac&&kd[i+5]==1){u32 g=kd[i+1]-6;
      if(g<=32&&(g!=w->gtklen||(u32)(kd[i+6]&3)!=w->gtkidx||diff(w->gtk,kd+i+8,g))){w->gtklen=g;w->gtkidx=kd[i+6]&3;cp(w->gtk,kd+i+8,g);cp(w->rsc,e+65,8);r|=WPA_SET_GTK;}}
  zero(kd,sizeof kd);
  if(info&8){*outlen=reply(w,e,0x30a,0,0,0,out);r|=WPA_SEND|WPA_DONE;if(!w->tk_set){w->tk_set=1;r|=WPA_SET_TK;}}
  else{*outlen=reply(w,e,0x302,0,0,0,out);r|=WPA_SEND;}
  return r;}
