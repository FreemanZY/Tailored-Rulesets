# Tailored-Rulesets

Curated and generated rule data for Surge. This repository contains public rule files, reproducible generators, tests, and source snapshots. It does not contain complete Surge profiles, credentials, proxy subscriptions, controller keys, or traffic logs.

## Published data

All loadable files are published under `dist/` and declare their format in the filename:

- `*_domainset.txt` contains hostnames only. An entry with a leading dot matches both the named domain and its subdomains.
- `*_ruleset.txt` contains typed Surge rules such as `DOMAIN-WILDCARD`, `IP-CIDR`, `IP-CIDR6`, `IP-ASN`, or `PROCESS-NAME`.
- `*_generated_*` is produced from a documented upstream source or retained as a legacy generated snapshot.
- `*_manual_ruleset.txt` contains reviewed additions kept outside automated sources. A manual category uses one typed RULE-SET so domains, IP ranges, and narrow regular expressions can be maintained together.

The main file families are:

| Family | Purpose |
| --- | --- |
| Apple, Google, and Microsoft | Official generated service data plus one manual RULE-SET per vendor |
| `ai_manual_ruleset.txt` and `proxy_targets_ruleset.txt` | Manually maintained service and target classifications |
| `high_traffic_ruleset.txt` | Domains and typed targets classified as bandwidth-intensive |
| `force_direct_ruleset.txt`, `reject_ruleset.txt`, `china_manual_ruleset.txt`, and `lan_ruleset.txt` | Manually maintained routing categories for a consuming profile |
| `tailscale_*` | Optional control, node, and subnet targets for an overlay-network policy |
| `local_dns_*` | Names intended for resolver selection rather than route selection |

Policy names, policy-group topology, rule precedence, and fallback behavior belong in the consuming Surge profile. Published rule files do not embed those choices. Comment-only files are valid placeholders with no active entries.

`china_enterprise_domainset.txt` contains a reviewed core set of major China enterprise and public-service domains. Alibaba coverage includes the current official roots for Taobao, Tmall and Tmall Global, Fliggy, Idle Fish, Taobao Instant Commerce, and AliDNS. JD coverage includes the current official China service roots and JD Cloud Distribution; the overseas JOYBUY, Russia, Thailand, and Indonesia roots are intentionally omitted from this China-direct set. Meituan and Dianping use their officially identified `meituan.com`, `dianping.com`, and `neixin.cn` roots, while observed `meituan.net` CDN hosts remain exact rules in the manual set. The core set also includes the dedicated GaiaWorks workforce-management root, Flyert and FlyerTrip service roots, Bosssoft's China e-bill root, and China UnionPay's published internet-service suffix. Reviewed official roots also cover MobTech / ZZT, Guanaitong, Igeidao, Dingdong Maicai, Tencent TRTC license delivery, Sobot, Xinstall, Starbucks China, and CITYBOX's current corporate domain. Caiyun uses its dedicated `caiyunapp.com` product and API root; other brand-like domains without an official public linkage remain outside the direct set. Didi coverage is limited to the China mobility roots supported by its official service and privacy pages; observed `didi.cn`, `didistatic.com`, and `xiaojukeji.com` hosts remain exact manual rules. China Railway 12306, China Eastern Airlines, and Atour use their officially identified `12306.cn`, `ceair.com`, and `yaduo.com` roots. Tencent coverage includes the `cdn-go.cn` SDK delivery root published in Tencent Cloud documentation. China Telecom's official customer-service pages use the `189.cn` root. The Huazhu entry uses the official `*.huazhu.com` scope to cover both the root and its subdomains. Umetrip uses its official `umetrip.com` root for services operated by Travelsky Mobile Technology. DCloud uses its official `dcloud.net.cn` infrastructure root for services operated by Digital Paradise (Beijing); its own support notice states that customer cloud functions use Alibaba Cloud or Tencent Cloud domains instead of this root. CITYBOX uses the dedicated `icitybox.cn` root, which redirects to its current official corporate site. GeeTest uses the explicit `*.geetest.com` allowlist published in its verification-service documentation. Tongdun uses its dedicated `tongdun.net` corporate and service root plus the exact `cn-fp.apitd.net` production endpoint published for its China device-fingerprint service. Other regional `apitd.net` endpoints are intentionally outside this direct set. Seven Ximalaya suffixes are based on the domains reconfirmed by the 2023 XMSRC scope. `china_enterprise_asn_ruleset.txt` adds network-owner matches for Alibaba AS24429/AS37963/AS45102, JD AS131486/AS137753, Tencent AS45090/AS132203, Baidu AS55967, Huawei Cloud China AS55990, Jinhua Weian InfoTech AS131516, and 21Vianet AS17428. The domain set is the primary classifier; ASN rules are a broader fallback because cloud and CDN networks can also host third-party traffic. Consumers should place ASN matches after explicit domain policies and must not treat network ownership as proof that a request belongs to the corresponding brand.

Baidu uses its BSRC-published `*.baidu.com` scope. Douyin uses its official `douyin.com` application and API root plus the `douyinpic.com` media root repeatedly published in Open Platform documentation. Yangshipin uses the official `yangshipin.cn` root operated for China Media Group. WavPub and Dr.Buho use their dedicated official roots; their current company pages identify operations in Tianjin and Chengdu respectively. Xiaoyuzhou uses its official `xiaoyuzhoufm.com` application root and dedicated `xyzcdn.net` media root. OpenInstall, Gcores, and China UnionPay use their dedicated official service roots. These suffixes replace narrower observed-host treatment where the official evidence supports the whole service root. The reviewed roots also cover CMB's dedicated `cmbimg.com` image services, the Shanghai citizen-service `eshimin.com` root, and ICBC's `icbc-ltd.com` corporate site.

`china_enterprise_manual_ruleset.txt` keeps manually observed China enterprise and public-service endpoints that are not covered by the reviewed core suffixes. Its comments separate Alibaba, WeChat/Weixin, Meituan/Dianping, Dingdong Maicai delivery, Xiaomi/Mijia, Didi, Ximalaya, CITIC, Tencent/QQ Music, JD, HROne, Luckin, Caiyun, public time service, Air Matters, Volcengine, Ctrip, NetEase Yunxin, CMB Wing Lung Bank, China Unicom, and Tongdun observations. The exact `cn-afp.apitd.net` entry is retained here because live DNS links it to Tongdun's legacy `fraudmetrix.cn` service infrastructure, while current official documentation only publishes `cn-fp.apitd.net`. Four legacy Taobao suffixes remain here because their public evidence is an older official developer allowlist. The Ximalaya group also retains `xmcdn.com` and `zhishidashi.com` from the official XMSRC v2.1 scope because they were not repeated in the narrower 2023 event list. Air Matters remains exact-host scoped because its Chinese application is operated by Beijing TianTi, while the global privacy notice identifies a separate Australian operator; the available evidence does not justify directing every subdomain of both roots. The observed Ctrip CDN host remains exact because current CSRC scope does not publish the entire `c-ctrip.com` suffix. The observed Volcengine player-license host remains exact because the official product documentation establishes the function but does not publish that full hostname or dedicate the parent CDN namespace to one workload. Meituan CDN, WeChat cloud, Alibaba intranet, Alibaba live-service, and CERNET time-service observations remain exact because their public sources do not establish suffix-wide matching for the observed namespaces. Exact business hosts remain `DOMAIN` rules when they are delivered through a shared cloud or CDN ASN, avoiding an ASN-wide classification of unrelated tenants. `force_direct_ruleset.txt` retains operational exceptions and entries whose ownership or purpose still needs review; `reject_ruleset.txt` contains reviewed rejection observations. Exact hosts remain `DOMAIN` rules unless the source explicitly used suffix semantics; generated actions never modify manual rulesets.

Spring Airlines' dedicated `ch.com` and `springairlines.com` roots are in the core DOMAIN-SET. Its [official company page](https://www.ch.com/Static/AboutUs) identifies `ch.com`, while its [current sign-in service](https://m.springairlines.com/login) and [published passenger terms](https://appmedia.springairlines.com/cmsstatic/2026/03/17/ysztj20250328en2.pdf) use `springairlines.com`. Tencent Music's two observed hosts remain exact manual rules: the [company's official contact page](https://www.tencentmusic.com/en-us/contact.html) establishes the group and domain, but does not establish a need to direct every subdomain. Oka Apps' four observed VidHub hosts likewise remain exact manual rules: its [official support page](https://okaapps.com/support) identifies the Nanjing operator and its [VidHub activation page](https://vh.api.okaapps.com/redeemPages/redeem.html) confirms one observed endpoint, without establishing suffix-wide routing for all Oka Apps products.

Shanghai Public Transportation Card uses the dedicated `sptcc.com` root: its [official website](https://www.sptcc.com/) and [Shanghai ETC privacy policy](https://etcfront.sptcc.com/static/standard/privacy/index.html) identify Shanghai Public Transportation Card Co., Ltd. Vistopia uses the dedicated `vistopia.com.cn` root: its [official website](https://www.vistopia.com.cn/) and [privacy policy](https://api.vistopia.com.cn/api/v1/web/privacy-policy) identify Beijing Vistopia Culture Media Co., Ltd. These core suffixes are B-level scope judgments based on dedicated service roots, rather than official wildcard allowlists.

Eight SF Express hosts remain exact manual rules. The [mainland privacy policy](https://www.sf-express.com/chn/en/privacy) and [historical Chinese policy](https://www.sf-express.com/chn/sc/privacy/20240308) establish the service namespace and mainland operator; the [mainland website](https://www.sf-express.com/chn/sc/privacy) directly references `www-static.sf-express.com`. The other seven hosts are C-level associations whose individual functions are not officially enumerated. The `sf-express.com` suffix and `ucmp.sf-express.com` remain outside this addition because regional service scope is not established. `api-map.meituan.net` also stays exact: the [official Meituan-hosted privacy policy](https://page.meituan.net/html/1630913857085_b153ae/index.html) establishes the Sankuai service namespace, without listing this map host. `m.toutiao.com` stays exact based on its [redirect to the official Toutiao website](https://m.toutiao.com/) and the [operator identification in the official site's footer](https://www.toutiao.com/topic/7468148193889667091/). These two C-level associations do not justify widening their parent namespaces.

The legacy import deliberately excludes private infrastructure names, conflicting direct copies of telemetry endpoints, broad duplicate MMTLS regular expressions, and four historical CDN `/32` observations whose present ownership and exclusivity were not established. `china_enterprise_manual_ruleset.txt` retains the narrower validated MMTLS URL rule.

Observed Meituan and Sankuai delivery hosts, JD Cloud shared-object-storage hosts, and 300hu service and video-delivery hosts remain exact manual rules. Their parent namespaces can serve multiple workloads or tenants, so the observations do not justify suffix-wide routing.

`china_carrier_asn_ruleset.txt` separately lists selected mainland backbone, provincial, inter-exchange, and IDC networks of China Telecom, China Unicom, and China Mobile. International networks such as CTGNet AS23764, China Unicom Global AS10099, and China Mobile International AS58453 are intentionally excluded. Carrier ASN matching is extremely broad and can include residential users, enterprise access, hosting, and unrelated content; profiles should place it after all explicit domain policies and keep it independently removable.

Reference sources for this curated data include [Alibaba Group businesses](https://www.alibabagroup.com/en-US/about-alibaba-businesses-1489022236378529792), [Alibaba Cloud firewall/proxy domains](https://help.aliyun.com/zh/management-console/configure-a-local-firewall-or-proxy-to-access-alibaba-cloud-services), [AliDNS DoH documentation](https://help.aliyun.com/zh/dns/httpdns-dns-over-https-doh), [Alibaba Alilang help](https://alilang.alibaba-inc.com/portal/help.htm?language=en), [Alibaba Cloud live-service integration](https://help.aliyun.com/en/live/im-server-integration), [MobTech / ZZT privacy scope](https://policy.zztfly.com/sdk/share/privacy), [Guanaitong](https://www.guanaitong.com/), [Guanaitong Open Platform](https://open.guanaitong.com/doc/seller/direct-connection-process/), [Dingdong Maicai login](https://ssov2.ddxq.mobi/passport/login), [Dingdong Maicai supplier platform](https://srm.ddxq.mobi/), [JD's official JSRC V9.1 scope](https://security-jsrc.s3.cn-north-1.jdcloud-oss.com/JSRC-V9.1.pdf), [JD JS SDK host documentation](https://opendoc.jd.com/jd-jssdk/v4/jd-webview.html), [Meituan's platform definition](https://rules-center.meituan.com/m/detail/guize/1408?activeRule=1), [Meituan Neixin product information](https://neixin.cn/home/aboutus), [Dianping's privacy policy](https://rules-center.meituan.com/m/detail/guize/605?activeRule=1), [GaiaWorks](https://www.gaiaworkforce.com/), [Flyert](https://www.flyert.com.cn/), [FlyerTrip](https://www.flyertrip.com/zh), [Bosssoft China e-bill domain disclosure](https://disc.static.szse.cn/disc/disk01/finalpage/2016-07-13/0df965bc-c90d-4ac9-b719-472a3f3550c7.PDF), [China UnionPay internet-domain notice](https://open.unionpay.com/tjweb/support/notice/detail?id=251), [Tencent TRTC domain guidance](https://intl.cloud.tencent.com/zh/document/product/1219/62833), [Sobot](https://www.soboten.com/), [Xinstall integration guide](https://www.xinstall.com/doc/integrationGuide/iOSIntegrationGuide.html), [Starbucks China privacy policy](https://www.starbucks.com.cn/en/help/legal/privacy-policy/), [HROne](https://hrone.com/about/), [Caiyun's official product and API site](https://www.caiyunapp.com/), [CITYBOX's official site](https://www.cityboxai.com/zh/index.html), [Didi's official website privacy notice](https://www.didiglobal.com/infocompliance), [Didi's China driver-service website](https://www.udache.com/), [Didi Enterprise documentation](https://opendocs.xiaojukeji.com/version2024/21997), [China Railway's official-channel notice](https://www.12306.cn/mormhweb/zxdt/202412/t20241211_43192.html), [China Eastern Airlines' MUSRC scope](https://src.ceair.com/announcement/detail?id=1), [Atour's corporate website](https://www.yaduo.com/), [Atour's privacy policy](https://wechat.yaduo.com/atour/static/privacy), [Tencent products](https://www.tencent.com/who-we-are/), [Tencent Cloud endpoints](https://intl.cloud.tencent.com/document/product/494/7246), [Tencent Cloud SDK delivery example](https://staticintl.cloudcachetci.com/doc/pdf/product/pdf/248_64884_zh.pdf), [Tencent Cloud mini-program delivery](https://cloud.tencent.com/document/product/1811/123089), [China Telecom contact channels](https://www.chinatelecom.com.cn/ct/xxgk/qylxfs/khfwlxfs/), [China Telecom company information](https://www.chinatelecom.com.cn/about/03/), [Air Matters China privacy policy](https://air-matters.com/app/zh-Hans/privacy_policy.html), [Air Matters global privacy policy](https://air-matters.com/app/en/privacy_policy.html), [Huazhu's official security scope](https://sec.huazhu.com/index.php?a=view&c=page&id=14&m=), [Huazhu business API endpoints](https://docs.huazhu.com/b2b/api/api/environment/), [Umetrip's privacy statement](https://www.umetrip.com/PrivacyOptimization/privacy.html), [Travelsky Mobile Technology's company profile](https://www.umetrip.com.cn/company), [DCloud's corporate website](https://dcloud.io/), [DCloud's official `dcloud.net.cn` support notice](https://ask.dcloud.net.cn/article/38877), [Baidu's official BSRC wildcard scope](https://bj.bcebos.com/bsrc-public/20191216181905646b0194e9982fcc.pdf), [Douyin's privacy policy](https://www.douyin.com/draft/douyin_agreement/douyin_agreement_privacy.html?id=6773901168964798477), [Douyin Open Platform media examples](https://developer.open-douyin.com/docs/resource/zh-CN/live-interactive-tools/development/tutorial/live-tool-guide), [Yangshipin's official website](https://www.yangshipin.cn/about/), [Yangshipin's operating company](https://company.yangshipin.cn/), [WavPub's company page](https://wav.pub/about/), [Dr.Buho's company page](https://www.drbuho.com/about), [GeeTest's official wildcard allowlist](https://docs.geetest.com/gt4/bypass), [Tongdun's official service site](https://www.tongdun.net/m/ai/platform), [TrustDecision China device-fingerprint endpoint](https://cn-doc.trustdecision.com/reference/fp-jd), [Ctrip's historical CSRC document host](https://sec.ctrip.com/bulletin/71.html), [Volcengine player-license documentation](https://www.volcengine.com/docs/4/65772), [Ximalaya's 2023 XMSRC scope](https://security.ximalaya.com/announcement/msg/127), [Ximalaya's XMSRC v2.1 scope](https://security.ximalaya.com/announcement/msg/54), [Huawei Cloud China peering data](https://www.peeringdb.com/asn/55990), [China Telecom Global Internet](https://www.chinatelecom-ctap.com/solutions/internet/), [China Unicom DIA](https://kr.chinaunicomglobal.com/products-dia.php), [Alibaba peering](https://peering.aliyun.com/), [Tencent peering](https://peering.tencent.com/), PeeringDB, and the relevant APNIC registration records. These files are curated snapshots and are not automatically synchronized with vendor changes.

Additional core-domain sources include [Xiaoyuzhou](https://www.xiaoyuzhoufm.com/), [OpenInstall privacy policy](https://www.openinstall.com/privacy.html), [Gcores](https://www.gcores.com/), and [China UnionPay](https://cn.unionpay.com/).

`china_enterprise_manual_ruleset.txt` contains a narrowly scoped `URL-REGEX` for plain HTTP WeChat MMTLS shortlinks sent directly to an IPv4 address. URL rules require Surge's HTTP engine; they do not inspect undecrypted HTTPS paths.

Raw base URL:

```text
https://raw.githubusercontent.com/FreemanZY/Tailored-Rulesets/refs/heads/main/dist/
```

A consuming profile can append a filename to that base URL and select its own policy, for example:

```ini
DOMAIN-SET,<raw-domainset-url>,<policy>
RULE-SET,<raw-ruleset-url>,<policy>,no-resolve
```

The core domain set includes official website roots for ICBC, ABC, BOC, CCB, Bank of Communications, CMB, and SPDB. It retains ABC's still-accessible `abchina.com`, includes CCB's current `ccb.cn`, and covers SPDB's alternate `95528.cn` and credit-card `spdbccc.com.cn`. ABC's older corporate-banking `95599.cn` and BOC's global `bankofchina.com` are omitted pending an explicit routing need. Overseas branch hosts also exist under `ccb.com`, `bankcomm.com`, and `cmbchina.com`; place specific host overrides before a China-direct policy for those branches. QQ Music is covered by Tencent's `qq.com`; observed shared-CDN delivery hosts remain exact entries in the manual set.

Bank sources: [ICBC domain guidance](https://www.icbc.com.cn/icbc/announceme/363.htm), [ABC domain migration](https://www.abchina.com/cn/PersonalServices/SvcBulletin/202207/t20220721_2168645.htm), [BOC site](https://www.boc.cn/), [CCB site](https://www.ccb.cn/chn/home/index.shtml), [Bank of Communications](https://www.bankcomm.com/BankCommSite/default.shtml), [CMB site](https://www.cmbchina.com/), [SPDB alternate address notice](https://www.spdb.com.cn/home/sygg/202607/t20260713_18247188.shtml), and [SPDB credit cards](https://www.spdbccc.com.cn/).

Pinduoduo's platform and open portal use `pinduoduo.com` and `yangkeduo.com`; its own published documents and media use `pddpic.com`. The latter also contains international-platform promotion documents, so an overseas host may need a higher-priority routing override. Freshippo's current `freshippo.com` is reached both directly and from the Alibaba Group-linked `freshhema.com`; `1688.com` was already in the core set. No comprehensive vendor endpoint inventory was found, and unrelated CDN or unverified brand-like suffixes are not added. Sources: [Pinduoduo platform agreement](https://pfile.pddpic.com/galerie-go/open_sdk/9372cfe1-780a-4b8b-95e1-4405de1cf43c.pdf), [Pinduoduo open platform](https://open.yangkeduo.com/), [Pinduoduo published privacy notice](https://pfile.pddpic.com/galerie-go/mms_file/3a0bdcc8-0b73-4cb4-ae9c-ff34facaed2c.pdf), [Alibaba Group business links](https://www.alibabagroup.com/en-US/about-alibaba-businesses-1747800973536919552), [Freshippo app](https://www.freshippo.com/down/app.html), and [1688 overview](https://www.alibabagroup.com/en-US/about-alibaba-businesses-1941299332078632960).

### Additional reviewed China service domains

The core set also covers the following dedicated service roots. Official sources establish the operator and service relationship; matching each root and all subdomains is a reviewed namespace inference, not a vendor-published wildcard endpoint inventory.

| Operator or service | Core roots | Primary sources |
| --- | --- | --- |
| China Unicom | `10010.com` | [Customer agreement](https://uac.10010.com/portal/html/login/module/agreementblank.html) |
| China Mobile and its service subsidiaries | `10086.cn`, `139.com`, `cmpassport.com`, `cmpay.com` | [Mobile privacy policy](https://wap.gd.10086.cn/ech/h5/app-protocol/safePro.html), [139 cloud privacy](https://pan.139.com/html5/privacy-policy.html), [Authentication agreement](https://wap.cmpassport.com/resources/html/2ndNum/contract2.html), [CMPay agreement](https://www.cmpay.com/info/zfxy/index.html) |
| Bilibili | `bilibili.com` | [Privacy policy](https://www.bilibili.com/blackboard/activity-dmrdauXLfI.html) |
| CITIC Bank | `citicbank.com` | [Bank disclosure](https://www.citicbank.com/esgzqsy/bgzl/gzzd/202401/P020250403354659241124.pdf) |
| DeepSeek | `deepseek.com` | [Privacy policy](https://cdn.deepseek.com/policies/zh-CN/deepseek-privacy-policy.html), [API endpoint](https://api-docs.deepseek.com/api/responses) |
| Kankanews | `kankanews.com` | [Privacy policy](https://www.kankanews.com/aboutcn/yszc.html) |
| Laifen | `laifen.net` | [Privacy policy](https://www.laifen.net/privacy) |
| China Media Group Yunting | `radio.cn` | [Privacy policy](https://ytweb.radio.cn/protocol/02.html) |
| Xuexi | `xuexi.cn` | [Service agreement](https://im-pages.xuexi.cn/agreement/service-agreement/index.html) |
| Zhangyue | `zhangyue.com` | [Product agreement](https://s.zhangyue.com/agreement/product) |

Related manual additions remain exact observed hosts. They do not expand shared or mixed-service parents such as `meituan.net`, `xiaojukeji.com`, `mi.com`, `ctrip.com`, `c-ctrip.com`, or `ecitic.com`. Sources establish brand or operator relationships unless they explicitly name the endpoint; this is not a comprehensive official allowlist. Additional sources include [Xiaomi privacy](https://www.mi.com/about/privacy), [Xiaomi insurance endpoint](https://api.miinsurtech.com/insurance/document/phone_accidentIns_id.html?from=mishop&id=5125118066703101952), [Meituan privacy](https://page.meituan.net/html/1630913857085_b153ae/index.html), [Didi service terms](https://es.xiaojukeji.com/falvtiaokuan), [CITIC Bank historical site disclosure](https://www.citicbank.com/esgzqen/bgzl/kcxfzbg/202308/P020230831383257879130.pdf), [Ctrip-hosted insurance privacy](https://webresource.c-ctrip.com/ResH5FlightOnline/R1/xproduct/ins/privacy_policy2.pdf), [Meishe SDK privacy](https://www.meishesdk.com/hm-privacy-policy-core.html), [Huatai agreement](https://m.zhangle.com/page/app_agreement/option.html), [Huatai website](https://www.htsc.com/), [China Unicom mall help](https://res.mall.10010.cn/mall/front/html/help/help_catalog_04.htm?resVer=20130914000130), [Beijing transportation card terms](https://prod-pioneer.bmac.com.cn/hunble/page/termsAndConditions.html), [Migu privacy](https://passport.migu.cn/portal/privacy/protocol?sourceid=204024), [Migu Video agreement](https://passport.aikan.miguvideo.com/portal/privacy/appprotocol?sourceid=204001), [Weibo privacy](https://weibo.com/signup/v5/privacy?param=1714867200021), [Sina Finance privacy](https://finance.sina.cn/app/SFAprivacy.shtml), and [Sina Mail privacy](https://mail.sina.com.cn/privacy_policy.html). Air Matters China sources are linked above. Unverified ownership and international-service candidates do not become new China enterprise rules solely because they matched a China ASN.

### Additional recycling, delivery, and employee-benefit services

The following dedicated service roots use reviewed suffix matching. The operator relationship is established by official company or legal pages; suffix-wide matching is a namespace inference rather than an official wildcard allowlist.

| Operator or service | Core root | Primary sources |
| --- | --- | --- |
| ATRenew / Aihuishou, operated by Shanghai Wanwuxinsheng Information Technology Group and affiliates | `aihuishou.com` | [Current privacy policy](https://www.aihuishou.com/privacy/index/), [Official site](https://www.aihuishou.com/) |
| Dangao Shushu, operated by Beijing Shenghuobangyang Network Technology | `dangaoss.com` | [Privacy policy](https://data.dangaoss.com/h5/acc/declare_policy), [Official service site](https://www.dangaoss.com/dgss/index.html) |
| JD instant delivery, operated by Dada's Shanghai service companies | `imdada.cn` | [Platform registration agreement](https://kuai.imdada.cn/app/html/protocol/registry) |

Jufubao and Qmai remain exact-host scoped because their platforms contain merchant or franchise services. AI Music School, Xiaohongshu, Didi, and Alibaba Travel additions also remain exact hosts: official sources establish the service namespace, but do not enumerate every observed internal endpoint or justify a suffix-wide mainland-only policy. Sources: [Jufubao company and product page](https://www.jufubao.cn/product/gonghui), [Qmai legal statement](https://www.qmai.com/declare/legal/), [Qmai resource references](https://www.qmai.com/about/), [AI Music School privacy policy](https://s.immusician.com/pricacies_url.html), [Xiaohongshu official site](https://www.xiaohongshu.com/explore), [Didi Enterprise privacy policy](https://es.xiaojukeji.com/falvtiaokuan), and [Alibaba Travel](https://www.alibtrip.com/). These namespace associations are narrower evidence than an official endpoint inventory. They do not add Xiaomi's global account service, unverified cloud-storage hosts, or the additional Didi marketing and Xiaohongshu telemetry candidates.

Official sources directly identify the exact New Calling, bank-resource, and mirror endpoints: [China Mobile New Calling privacy policy](https://newcall.yhszd.com/newcall/protocol/privacy/home-privacy.html), [CMB site resource references](https://www.cmbchina.com/), [TUNA PyPI configuration](https://mirrors.tuna.tsinghua.edu.cn/help/pypi/), [USTC mirror configuration](https://unicom.mirrors.ustc.edu.cn/help/anaconda.html), [Alibaba Cloud npm mirror migration](https://developer.aliyun.com/mirror/NPM/), [Huawei Cloud SDK mirror configuration](https://support.huaweicloud.com/usermanual-mirrors/mirrors_hlp_0004.html), and [Qiniu form upload](https://developer.qiniu.com/kodo/1272/form-upload?portal_modal=1). Qiniu's [regional upload guidance](https://developer.qiniu.com/kodo/1326/how-to-upload-photos-to-seven-niuyun-base64-code) identifies `upload.qiniup.com` as the East China endpoint; other regional upload hosts and the whole `qiniup.com` suffix are not added. Mirror and resource hosts can deliver third-party content, so an exact routing entry is not a trust assertion about that content. Shared CDN and cloud suffixes remain outside these additions, and explicit proxy or reject policies should retain higher priority.

Reviewed on 2026-11-19, nine further endpoints remain exact manual rules. University mirror operators and hostnames are documented by the [Lanzhou University mirror](https://mirror.lzu.edu.cn/), [Nanjing University endpoint table](https://doc.nju.edu.cn/books/e1654/page/45fbc), [BFSU mirror](https://mirrors.bfsu.edu.cn/), and [SJTUG mirror](https://mirrors.sjtug.sjtu.edu.cn/). [Solidot's terms](https://www.solidot.org/terms) name its Beijing operator, and its [official homepage](https://www.solidot.org/) directly embeds `icon.solidot.org` assets; only the observed website and resource hosts are included. [Shumei's Web SDK documentation](https://help.ishumei.com/docs/tw/captcha/web/developDoc) identifies `castatic.fengkongcloud.cn` for Beijing/default resources and lists overseas alternatives separately. An [official Xiaohongshu school page](https://school.xiaohongshu.com/helper/detail/770?jumpFrom=school) links a PDF on `fe-video-qc.xhscdn.com`, establishing exact endpoint use. These additions do not promote university, Solidot, Shumei or XHS parent suffixes, add inferred CDN siblings, or assert that an exact hostname cannot serve international users. Explicit proxy and reject policies should retain higher priority.

## Automated sources

### Apple

`scripts/update_apple_rules.py` reads Apple's official [enterprise network article](https://support.apple.com/en-us/101555). The daily workflow parses every endpoint table, the firewall hostname pattern, and the published IPv4 and IPv6 ranges.

Links used by the automation and its consumers:

- Official source: <https://support.apple.com/en-us/101555>
- GitHub Actions workflow: <https://github.com/FreemanZY/Tailored-Rulesets/actions/workflows/update-apple-rules.yml>
- Structured source snapshot: <https://github.com/FreemanZY/Tailored-Rulesets/blob/main/sources/apple_enterprise_networks.json>
- DOMAIN-SET raw file: <https://raw.githubusercontent.com/FreemanZY/Tailored-Rulesets/refs/heads/main/dist/apple_generated_domainset.txt>
- IP RULE-SET raw file: <https://raw.githubusercontent.com/FreemanZY/Tailored-Rulesets/refs/heads/main/dist/apple_generated_ip_ruleset.txt>

The structured snapshot in `sources/apple_enterprise_networks.json` retains each source row with its section, ports, protocols, operating systems, description, proxy-support field, links, publication date, and recent-change notes. A semantic hash prevents presentation-only HTML changes from rewriting the generated files.

Exact source hostnames remain exact. A standard source wildcard such as `*.example.com` becomes `.example.com`; wildcard forms that cannot be represented precisely by DOMAIN-SET cause the update to fail for review. The Apple workflow owns:

- `dist/apple_generated_domainset.txt`
- `dist/apple_generated_ip_ruleset.txt`
- `sources/apple_enterprise_networks.json`

The remaining entries in `apple_manual_ruleset.txt` were migrated from the earlier generated snapshot when the official source did not preserve their previous matching scope. Their original provenance was not recorded, so they remain review candidates rather than official Apple declarations. The Apple-specific CNAME suffixes `apple.com.akadns.net` and `apple.com.edgekey.net` are retained, while the shared-parent suffixes `com.akadns.net` and `com.edgekey.net` were removed because they could classify unrelated tenants. Manual suffixes duplicating exact current official entries were also removed so the generated source controls their scope. The workflow never modifies the manual file.

Run the offline consistency check with:

```shell
python scripts/update_apple_rules.py --check
```

### Microsoft

`scripts/update_microsoft_rules.py` combines the official Microsoft 365 endpoint web service, the required-services table from the HTML of the official Power Apps limits and configuration page, and six fixed Microsoft documentation sources for Visual Studio Code, Windows 11, NCSI, Windows Time, and Whiteboard. Microsoft 365 covers Worldwide, China (21Vianet), USGovDoD, and USGovGCCHigh; all service areas, categories, required and optional records, IPv4, and IPv6 are retained. Each supplemental source has an explicit parser contract and minimum required entries so upstream format drift fails the update instead of silently dropping rules.

Links used by the automation and its consumers:

- Official web service documentation: <https://learn.microsoft.com/en-us/microsoft-365/enterprise/microsoft-365-ip-web-service?view=o365-worldwide>
- API base: <https://endpoints.office.com>
- Official Power Apps endpoint table: <https://learn.microsoft.com/en-us/power-apps/limits-and-config>
- Visual Studio Code network connections: <https://code.visualstudio.com/docs/setup/network>
- Windows 11 Enterprise endpoints: <https://learn.microsoft.com/en-us/windows/privacy/manage-windows-11-endpoints>
- Windows 11 non-Enterprise endpoints: <https://learn.microsoft.com/en-us/windows/privacy/windows-11-endpoints-non-enterprise-editions>
- NCSI connectivity guidance: <https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/internet-explorer-edge-open-connect-corporate-public-network>
- Windows Time settings: <https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings>
- Whiteboard network requirements: <https://learn.microsoft.com/en-us/surface-hub/whiteboard-collaboration>
- GitHub Actions workflow: <https://github.com/FreemanZY/Tailored-Rulesets/actions/workflows/update-microsoft-rules.yml>
- Structured source snapshot: <https://github.com/FreemanZY/Tailored-Rulesets/blob/main/sources/microsoft_endpoints.json>
- DOMAIN-SET raw file: <https://raw.githubusercontent.com/FreemanZY/Tailored-Rulesets/refs/heads/main/dist/microsoft_generated_domainset.txt>
- Mixed RULE-SET raw file: <https://raw.githubusercontent.com/FreemanZY/Tailored-Rulesets/refs/heads/main/dist/microsoft_generated_ruleset.txt>

`sources/microsoft_endpoints.json` preserves the Microsoft 365 source versions, instances, ports, categories, requirement flags, ExpressRoute flags, and notes. It also preserves each Power Apps table row and the parsed records, document dates, canonical URLs, and semantic hashes for all supplemental sources. Standard `*.` patterns become DOMAIN-SET suffixes. Partial-label and middle-label wildcards remain `DOMAIN-WILDCARD` entries in the mixed ruleset. The documented Dynamics CRM region template is expanded into its published numbered forms; local-only `localhost` and `127.0.0.1` entries remain source metadata and are not emitted as routing rules.

`dist/microsoft_manual_ruleset.txt` now contains thirteen reviewed observations not covered by the current official-source contract. It retains two observed OneDrive file hosts, an Azure IoT host, a Microsoft personal-content host, six observed Edge or Teams hosts, and two Bing delivery hosts at exact scope. `in.appcenter.ms` remains manual because [Visual Studio App Center was retired](https://learn.microsoft.com/en-us/appcenter/diagnostics/upload-crashes); a retired endpoint is not suitable for ongoing source automation. Officially published VS Code, Windows, NCSI, Windows Time, Whiteboard, MSN, Windows Update, and storage endpoints were removed from the manual file after becoming traceable generated entries. The workflow never modifies the manual file.

The Microsoft workflow owns:

- `dist/microsoft_generated_domainset.txt`
- `dist/microsoft_generated_ruleset.txt`
- `sources/microsoft_endpoints.json`

Run the offline consistency check with:

```shell
python scripts/update_microsoft_rules.py --check
```

### Google

`scripts/update_google_rules.py` reads six fixed Google documentation pages and two official IP-range feeds. It does not recursively crawl documentation links.

HTML sources:

- [Google Workspace host allowlist](https://knowledge.workspace.google.com/admin/getting-started/set-up-a-google-workspace-host-name-allowlist)
- [Firewall and proxy settings](https://knowledge.workspace.google.com/admin/security/firewall-and-proxy-settings)
- [Obtain Google IP address ranges](https://knowledge.workspace.google.com/admin/security/obtain-google-ip-address-ranges)
- [ChromeOS hostname allowlist](https://support.google.com/chrome/a/answer/6334001)
- [Meet network requirements](https://knowledge.workspace.google.com/admin/meet/prepare-your-network-for-meet-meetings-and-live-streams)
- [Drive and Sites firewall settings](https://knowledge.workspace.google.com/admin/drive/drive-and-sites-firewall-and-proxy-settings)

IP sources:

- [Google service prefixes (`goog.json`)](https://www.gstatic.com/ipranges/goog.json)
- [Customer Google Cloud prefixes (`cloud.json`)](https://www.gstatic.com/ipranges/cloud.json)

The generator computes the CIDR difference `goog.json - cloud.json` with Python's IP network operations. This prevents customer Google Cloud prefixes from being classified wholesale as Google service traffic. Meet media ranges retain their separate source relationship in the snapshot.

Exact hostnames remain exact, standard `*.` patterns become DOMAIN-SET suffix entries, and partial-label patterns remain `DOMAIN-WILDCARD` rules. Numeric `[0-9]` templates are expanded. Country placeholders for Google Account hosts use the documented compatibility expansion `DOMAIN-WILDCARD,accounts.google.*`; this broader interpretation is marked in the output and source snapshot.

Links used by the automation and its consumers:

- GitHub Actions workflow: <https://github.com/FreemanZY/Tailored-Rulesets/actions/workflows/update-google-rules.yml>
- Structured source snapshot: <https://github.com/FreemanZY/Tailored-Rulesets/blob/main/sources/google_endpoints.json>
- DOMAIN-SET raw file: <https://raw.githubusercontent.com/FreemanZY/Tailored-Rulesets/refs/heads/main/dist/google_generated_domainset.txt>
- Mixed RULE-SET raw file: <https://raw.githubusercontent.com/FreemanZY/Tailored-Rulesets/refs/heads/main/dist/google_generated_ruleset.txt>

The Google workflow owns:

- `dist/google_generated_domainset.txt`
- `dist/google_generated_ruleset.txt`
- `sources/google_endpoints.json`

`google_manual_ruleset.txt` retains 414 entries from the previous generated file whose original provenance was not recorded and which are not covered by the current official-source contract. The review removed 674 entries already covered by generated suffixes and narrowed 32 legacy suffix rules to the exact hostnames published by the current official sources. The workflow never modifies this manual file.

Run the offline consistency check with:

```shell
python scripts/update_google_rules.py --check
```

Generated outputs should not be edited manually. All three workflows update only their declared generated files after parsing and repository tests succeed.

## Manual data and DNS observations

Manual domains should be backed by an observed request hostname, TLS SNI, HTTP Host, or another reviewable source. A DNS-only CNAME target is not necessarily visible to Surge's domain rules and should not be copied automatically.

Each manually maintained category uses one `*_ruleset.txt` file. Use `DOMAIN` for an exact hostname, `DOMAIN-SUFFIX` only when suffix scope is intentional, and typed IP or URL rules when needed. Group related entries with comments inside the file. DOMAIN-SET files are reserved for generated output or reviewed data derived from official sources.

Resolver results, network ownership, or the location of an IP address are evidence for analysis rather than an automatic routing decision. Observations from different resolvers or egress paths should remain distinguishable when preparing candidates.

## Validation

Run all deterministic generator and published-file checks with:

```shell
python -m unittest discover -s tests -v
```

Before consuming a changed file, review the generated diff, verify its raw URL, and validate the final profile with the Surge version that will load it.
