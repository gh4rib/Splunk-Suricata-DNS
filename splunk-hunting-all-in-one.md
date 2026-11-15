# Splunk hunting - all data models in one file (Splunk 8.2.2)

This file replaces `web-datamodel-hunting.md` and `datamodel-hunting-part2.md`.

| Part | Data model | Prefix |
|---|---|---|
| A | `Web.Web` | `Web.` |
| B | `Network_Resolution.DNS` | `DNS.` |
| C | `Flow.Suricata` | `Suricata.` |
| D | `Intrusion_Detection.IDS_Attacks` | `IDS_Attacks.` |
| E | `Email.Email` | `Email.` |
| F | `Malware.Malware_Attacks` | `Malware_Attacks.` |
| G | `Vulnerabilities.Vulnerabilities` | `Vulnerabilities.` |
| H | several models together | |
| I | raw index and tsidx (`TERM` / `PREFIX`) | |

## Rules used everywhere

* **No macros.** Internal ranges are inline (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`);
  add your DMZ and public ranges beside them. If CIDR in `tstats where` returns nothing on
  your build, use wildcards (`Web.src_ip="10.*"`).
* **IPs and ports are shown as themselves, each one once.** `values()` returns the unique
  list, so `src_ip`, `dest_ip`, `dest_port`, `src_port` are real values, never a count and
  never repeated. A count column (`n_src`) sits beside long lists. Only `src_port` is cut
  to 20 values (client ports are random); delete that `mvindex` line to see all.
* **`Web.status`** is read like this in every attack query:
  `2xx` = it worked, `5xx` = the payload reached the code and broke it, `3xx` = redirect,
  `401/403` = denied, other `4xx` = rejected or not found.
* tstats first with a narrow `where`; `eval` / `rex` only on the small result;
  `fillnull_value="-"` when an optional field is in `by`.
* Model names: if your model is `All_Email`, `Network_Traffic` or `IntrusionDetection`,
  change the name after `datamodel=` and the prefix (one find-and-replace per part).
* Malware and Vulnerabilities still use the standard CIM field names (I have not seen yours).

## Check any model before using its part

```spl
| datamodel Web Web search | head 20000
| fieldsummary maxvals=5 | search field="Web.*" | table field count distinct_count values
```
Change `Web Web` to `Flow Suricata`, `Email Email`, `Intrusion_Detection IDS_Attacks`,
`Network_Resolution DNS`, `Malware Malware_Attacks`, `Vulnerabilities Vulnerabilities`.
A field with a low `count` is mostly empty; queries that rely on it will miss rows.

---

# Part A - Web.Web

Fields: `src src_ip src_port src_bunit src_category dest dest_ip dest_port dest_bunit site
url uri_path uri_query http_method http_content_type http_user_agent form_data server
status protocol_stack duration app category bunit user_bunit`.

```spl
| tstats summariesonly=t count from datamodel=Web.Web by Web.status Web.http_method | sort - count
```

## A1. Inventory and exposure

### A1.1 Internal web servers reached from the internet

```spl
| tstats summariesonly=t count values(Web.src_ip) as src_ip values(Web.src_bunit) as src_bunit
    values(Web.http_method) as methods values(Web.status) as status values(Web.server) as server
    min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where NOT (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.protocol_stack fillnull_value="-"
| rename Web.* as *
| eval n_src=mvcount(src_ip), src_ip=mvindex(src_ip,0,49)
| eval site_is_ip=if(match(site,"^[\d.]+(:\d+)?$"),"yes","no")
| eval answers=case(isnotnull(mvfind(status,"^2")),"serves content", isnotnull(mvfind(status,"^3")),"redirects only",
                    isnotnull(mvfind(status,"^40[13]$")),"asks for login / denies", true(),"errors only")
| convert ctime(first) ctime(last) | sort - n_src
```
`src_ip` shows the first 50 outside clients, `n_src` the real number. A `site` you do not
know is a forgotten virtual host; `site_is_ip=yes` means it is reached without a name.

### A1.2 Server banner parser (product, version, OS, modules)

```spl
| tstats summariesonly=t count values(Web.src_bunit) as src_bunit values(Web.site) as sites
    min(_time) as first max(_time) as last
  from datamodel=Web.Web where Web.server=*
  by Web.dest_ip Web.dest_port Web.dest_bunit Web.server fillnull_value="-"
| rename Web.* as *
| rex field=server max_match=10 "(?<component>[A-Za-z][\w.+-]*/\d[\w.-]*)"
| rex field=server "\((?<os_hint>[^)]+)\)"
| eval s=lower(server)
| eval family=case(
    match(s,"apache-coyote|tomcat"),"Tomcat", match(s,"^apache|httpd"),"Apache httpd",
    match(s,"openresty"),"OpenResty", match(s,"tengine"),"Tengine", match(s,"nginx"),"nginx",
    match(s,"microsoft-iis"),"IIS", match(s,"microsoft-httpapi"),"HTTP.sys service", match(s,"kestrel"),"ASP.NET Core Kestrel",
    match(s,"jetty"),"Jetty", match(s,"undertow|wildfly|jboss"),"WildFly / JBoss", match(s,"weblogic"),"WebLogic",
    match(s,"websphere"),"WebSphere", match(s,"glassfish|payara"),"GlassFish",
    match(s,"gunicorn|uvicorn|hypercorn|waitress|daphne|tornado|twisted|cherrypy"),"Python app server",
    match(s,"werkzeug"),"Flask dev server", match(s,"simplehttp|basehttp|wsgiserver"),"Python built-in server",
    match(s,"php/|php-cli"),"PHP built-in server", match(s,"puma|unicorn|thin|webrick|passenger"),"Ruby app server",
    match(s,"cowboy|mochiweb|yaws"),"Erlang / Elixir", match(s,"caddy"),"Caddy", match(s,"lighttpd"),"lighttpd",
    match(s,"litespeed"),"LiteSpeed", match(s,"envoy|istio"),"Envoy / Istio", match(s,"varnish|squid|trafficserver"),"cache / proxy",
    match(s,"cloudflare|akamai|arvancloud|sucuri|imperva|incapsula|cloudfront|fastly|bigip|awselb|netscaler"),"CDN / WAF / load balancer",
    match(s,"miniserv"),"Webmin", match(s,"mikrotik|routeros"),"MikroTik",
    match(s,"goahead|boa/|rompager|uc-httpd|mini_httpd|thttpd|micro_httpd|app-webs|dnvrs-webs|allegro|virata|zk web"),"embedded / IoT",
    match(s,"minio"),"MinIO", match(s,"splunkd"),"Splunk", match(s,"synapse"),"Matrix Synapse", true(),"other")
| eval flag=case(
    match(server,"Apache/2\.4\.(49|50)\b"),"CRITICAL path traversal / RCE (CVE-2021-41773 / 42013)",
    match(server,"Apache/2\.(0|2)\."),"end-of-life Apache", match(server,"Microsoft-IIS/(5|6|7)\."),"end-of-life IIS",
    match(server,"PHP/(5|7|8\.0|8\.1)\."),"PHP without security support", match(server,"OpenSSL/(0\.|1\.0|1\.1)"),"end-of-life OpenSSL",
    match(s,"simplehttp|basehttp"),"ad-hoc Python server (file staging?)", match(s,"werkzeug"),"Flask debug server", true(),null())
| eval zone=if(match(dest_ip,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"),"internal","external")
| stats sum(count) as requests values(src_bunit) as src_bunit values(component) as components values(os_hint) as os_hint
        values(flag) as flag values(sites) as sites min(first) as first max(last) as last by zone family dest_ip dest_port dest_bunit
| convert ctime(first) ctime(last) | sort zone family dest_ip
```
`Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f PHP/7.4.3` becomes `components` = three versions and
`os_hint` = Ubuntu. Version rules go stale: check current support dates before acting.

### A1.3 Technology and products by URL path (only paths that exist)

```spl
| tstats summariesonly=t count values(Web.src_ip) as src_ip values(Web.src_bunit) as src_bunit
    values(Web.status) as status values(Web.server) as server
  from datamodel=Web.Web
  where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
    (Web.status=2* OR Web.status=3* OR Web.status=401 OR Web.status=403)
    (Web.uri_path="*.php" OR Web.uri_path="*.jsp" OR Web.uri_path="*.jspx" OR Web.uri_path="*.do" OR Web.uri_path="*.action"
     OR Web.uri_path="*.aspx" OR Web.uri_path="*.ashx" OR Web.uri_path="*.asmx" OR Web.uri_path="*.axd" OR Web.uri_path="*.svc"
     OR Web.uri_path="*.xhtml" OR Web.uri_path="*.jsf" OR Web.uri_path="*.jspa" OR Web.uri_path="*.cfm" OR Web.uri_path="*.cgi"
     OR Web.uri_path="/_ignition/*" OR Web.uri_path="/telescope*" OR Web.uri_path="/horizon*" OR Web.uri_path="/livewire/*"
     OR Web.uri_path="/sanctum/*" OR Web.uri_path="/_debugbar/*" OR Web.uri_path="/broadcasting/*"
     OR Web.uri_path="/_profiler*" OR Web.uri_path="/_wdt/*" OR Web.uri_path="/bundles/*"
     OR Web.uri_path="/wp-content/*" OR Web.uri_path="/wp-includes/*" OR Web.uri_path="/wp-json/*" OR Web.uri_path="/wp-admin/*"
     OR Web.uri_path="/sites/default/*" OR Web.uri_path="/core/misc/*" OR Web.uri_path="/administrator/*" OR Web.uri_path="/components/com_*"
     OR Web.uri_path="/pub/static/*" OR Web.uri_path="/rest/V1/*" OR Web.uri_path="/manager/*" OR Web.uri_path="/host-manager/*"
     OR Web.uri_path="*;jsessionid=*" OR Web.uri_path="/actuator*" OR Web.uri_path="*/api-docs*" OR Web.uri_path="*/swagger*"
     OR Web.uri_path="/_blazor*" OR Web.uri_path="/signalr/*" OR Web.uri_path="/_layouts/*" OR Web.uri_path="/_vti_bin/*"
     OR Web.uri_path="/_next/*" OR Web.uri_path="/_nuxt/*" OR Web.uri_path="/socket.io/*" OR Web.uri_path="/static/admin/*"
     OR Web.uri_path="/rails/*" OR Web.uri_path="/packs/*" OR Web.uri_path="*/graphql*" OR Web.uri_path="/_matrix/*"
     OR Web.uri_path="/api/v1/namespaces*" OR Web.uri_path="/v2/_catalog*" OR Web.uri_path="*/containers/json*"
     OR Web.uri_path="/_cat/*" OR Web.uri_path="/_cluster/*" OR Web.uri_path="/api/v1/query*" OR Web.uri_path="/metrics"
     OR Web.uri_path="/v1/sys/*" OR Web.uri_path="/v1/agent/*" OR Web.uri_path="/v1/kv/*" OR Web.uri_path="/api/v4/*"
     OR Web.uri_path="/api/kernels*" OR Web.uri_path="/api/overview*" OR Web.uri_path="/solr/*" OR Web.uri_path="/jenkins/*"
     OR Web.uri_path="/crumbIssuer*" OR Web.uri_path="/service/rest/*" OR Web.uri_path="/artifactory/*" OR Web.uri_path="/zabbix/*"
     OR Web.uri_path="/rest/api/*" OR Web.uri_path="/sap/*" OR Web.uri_path="/adfs/*" OR Web.uri_path="/realms/*" OR Web.uri_path="/auth/realms/*"
     OR Web.uri_path="/minio/*" OR Web.uri_path="/grafana/*" OR Web.uri_path="/api/dashboards/*" OR Web.uri_path="/app/kibana*"
     OR Web.uri_path="/phpmyadmin/*" OR Web.uri_path="/pgadmin*" OR Web.uri_path="/roundcube/*" OR Web.uri_path="/owa/*" OR Web.uri_path="/ecp/*"
     OR Web.uri_path="/remote.php/*" OR Web.uri_path="/guacamole/*" OR Web.uri_path="/nagios/*" OR Web.uri_path="/remote/login*"
     OR Web.uri_path="/vpn/*" OR Web.uri_path="/+CSCOE+/*" OR Web.uri_path="/global-protect/*" OR Web.uri_path="/dana-na/*"
     OR Web.uri_path="/tmui/*" OR Web.uri_path="/ui/login*" OR Web.uri_path="/users/sign_in" OR Web.uri_path="/wsman*"
     OR Web.uri_path="/cgi-bin/luci*" OR Web.uri_path="/webfig/*" OR Web.uri_path="/nginx_status*" OR Web.uri_path="/server-status*")
  by Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path fillnull_value="-"
| rename Web.* as *
| eval p=lower(uri_path)
| eval tech=case(
    match(p,"^/(_ignition|telescope|horizon|livewire|sanctum|_debugbar|broadcasting)"),"Laravel",
    match(p,"^/(_profiler|_wdt|bundles)"),"Symfony", match(p,"^/wp-(content|includes|json|admin)"),"WordPress",
    match(p,"^/(sites/default|core/misc)/"),"Drupal", match(p,"^/(administrator|components/com_)"),"Joomla",
    match(p,"^/(pub/static|rest/v1)/"),"Magento", match(p,"^/(manager|host-manager)/|;jsessionid=|\.jspx?$"),"Tomcat / JSP",
    match(p,"\.(do|action)$"),"Struts / Java MVC", match(p,"^/actuator"),"Spring Boot", match(p,"\.(xhtml|jsf)$"),"JSF",
    match(p,"\.jspa$|^/rest/api/"),"Atlassian (Jira / Confluence)", match(p,"^/(_layouts|_vti_bin)/"),"SharePoint",
    match(p,"^/(_blazor|signalr)"),"ASP.NET Core", match(p,"\.(aspx|ashx|asmx|axd|svc)$"),"ASP.NET",
    match(p,"^/_next/"),"Next.js", match(p,"^/_nuxt/"),"Nuxt", match(p,"^/socket\.io/"),"Node socket.io",
    match(p,"^/static/admin/"),"Django", match(p,"^/(rails|packs)/"),"Ruby on Rails", match(p,"graphql"),"GraphQL API",
    match(p,"api-docs|swagger"),"OpenAPI / Swagger", match(p,"^/_matrix/"),"Matrix homeserver",
    match(p,"^/api/v1/namespaces"),"Kubernetes API", match(p,"^/v2/_catalog"),"Docker registry", match(p,"/containers/json"),"Docker API",
    match(p,"^/_(cat|cluster)/"),"Elasticsearch", match(p,"^/(api/v1/query|metrics$)"),"Prometheus / exporter",
    match(p,"^/v1/sys/"),"Vault", match(p,"^/v1/(agent|kv)/"),"Consul", match(p,"^/api/v4/|^/users/sign_in"),"GitLab",
    match(p,"^/api/kernels"),"Jupyter", match(p,"^/api/overview"),"RabbitMQ management", match(p,"^/solr/"),"Solr",
    match(p,"^/(jenkins/|crumbissuer)"),"Jenkins", match(p,"^/service/rest/"),"Nexus", match(p,"^/artifactory/"),"Artifactory",
    match(p,"^/zabbix/"),"Zabbix", match(p,"^/sap/"),"SAP", match(p,"^/adfs/"),"ADFS", match(p,"^/(auth/)?realms/"),"Keycloak",
    match(p,"^/minio/"),"MinIO", match(p,"^/(grafana/|api/dashboards/)"),"Grafana", match(p,"^/app/kibana"),"Kibana",
    match(p,"^/phpmyadmin/"),"phpMyAdmin", match(p,"^/pgadmin"),"pgAdmin", match(p,"^/roundcube/"),"Roundcube",
    match(p,"^/(owa|ecp)/"),"Exchange", match(p,"^/remote\.php/"),"Nextcloud / ownCloud", match(p,"^/guacamole/"),"Guacamole",
    match(p,"^/nagios/"),"Nagios", match(p,"^/remote/login"),"FortiGate SSL-VPN", match(p,"^/vpn/"),"Citrix NetScaler",
    match(p,"^/\+cscoe\+/"),"Cisco ASA VPN", match(p,"^/global-protect/"),"Palo Alto GlobalProtect", match(p,"^/dana-na/"),"Ivanti / Pulse",
    match(p,"^/tmui/"),"F5 BIG-IP", match(p,"^/ui/login"),"VMware", match(p,"^/wsman"),"WinRM",
    match(p,"^/cgi-bin/luci"),"OpenWrt LuCI", match(p,"^/webfig/"),"MikroTik WebFig",
    match(p,"^/nginx_status"),"nginx status page", match(p,"^/server-status"),"Apache status page",
    match(p,"\.cfm$"),"ColdFusion", match(p,"\.cgi$"),"CGI", match(p,"\.php$"),"PHP")
| where isnotnull(tech)
| eval from=if(mvcount(mvfilter(NOT match(src_ip,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")))>0,"EXTERNAL","internal only")
| stats sum(count) as requests values(from) as reached_from values(src_bunit) as src_bunit values(status) as status
        values(server) as server values(uri_path) as sample_paths by dest_ip dest_port dest_bunit site tech
| eval sample_paths=mvindex(sample_paths,0,3)
| sort dest_ip tech
```
Only answered paths count, so each row is real. `PHP` + `Laravel` + banner `nginx` = an
nginx / PHP-FPM / Laravel stack. VPN portals, Exchange, consoles and infrastructure APIs
with `reached_from=EXTERNAL` are where mass exploitation starts.

### A1.4 Technology by hidden form fields

```spl
| tstats summariesonly=t count values(Web.src_bunit) as src_bunit values(Web.status) as status
  from datamodel=Web.Web
  where (Web.form_data="*_token=*" OR Web.form_data="*csrfmiddlewaretoken*" OR Web.form_data="*authenticity_token*"
     OR Web.form_data="*__VIEWSTATE*" OR Web.form_data="*__RequestVerificationToken*" OR Web.form_data="*javax.faces.ViewState*"
     OR Web.form_data="*_wpnonce*" OR Web.form_data="*form_build_id*" OR Web.form_data="*csrf_test_name*" OR Web.form_data="*_csrf*"
     OR Web.form_data="*YII_CSRF_TOKEN*" OR Web.form_data="*struts.token*" OR Web.form_data="*form_key=*"
     OR Web.uri_query="*option=com_*" OR Web.uri_query="*sap-client*" OR Web.uri_query="*PHPSESSID*")
  by Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path Web.uri_query Web.form_data fillnull_value="-"
| rename Web.* as *
| eval f=uri_query."&".form_data
| eval tech=case(
    match(f,"csrfmiddlewaretoken"),"Django", match(f,"authenticity_token"),"Ruby on Rails",
    match(f,"__RequestVerificationToken"),"ASP.NET MVC / Core", match(f,"__VIEWSTATE"),"ASP.NET WebForms",
    match(f,"javax\.faces\.ViewState"),"JSF", match(f,"_wpnonce"),"WordPress", match(f,"form_build_id"),"Drupal",
    match(f,"csrf_test_name"),"CodeIgniter", match(f,"YII_CSRF_TOKEN|_csrf-frontend"),"Yii", match(f,"_csrf_token"),"Symfony",
    match(f,"struts\.token"),"Struts", match(f,"form_key="),"Magento", match(f,"option=com_"),"Joomla", match(f,"sap-client"),"SAP",
    match(f,"(^|&)_csrf="),"Spring Security", match(f,"(^|&)_token="),"Laravel", match(f,"PHPSESSID"),"PHP")
| where isnotnull(tech)
| stats sum(count) as requests values(src_bunit) as src_bunit values(status) as status values(uri_path) as sample_paths
        by dest_ip dest_port dest_bunit site tech
| eval sample_paths=mvindex(sample_paths,0,3) | sort dest_ip tech
```
Works when the banner is hidden and URLs are clean.

### A1.5 Technology from user agents (servers' own outbound requests, tools, old clients)

```spl
| tstats summariesonly=t count values(Web.dest_ip) as dest_ip values(Web.dest_port) as dest_port
    values(Web.dest_bunit) as dest_bunit values(Web.src_port) as src_port values(Web.status) as status
    min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
  by Web.src_ip Web.src_bunit Web.src_category Web.http_user_agent fillnull_value="(none)"
| rename Web.* as *
| eventstats dc(src_ip) as ua_hosts by http_user_agent
| eval ua=http_user_agent
| eval kind=case(
    match(ua,"^WordPress/"),"server: WordPress", match(ua,"(?i)drupal"),"server: Drupal", match(ua,"(?i)joomla"),"server: Joomla",
    match(ua,"(?i)guzzlehttp|symfony httpclient|^php/|laminas"),"server: PHP app",
    match(ua,"(?i)apache-httpclient|^java/|jakarta|okhttp|reactornetty|jersey"),"app: Java",
    match(ua,"(?i)python-requests|python-urllib|aiohttp|httpx|urllib3|scrapy"),"app: Python",
    match(ua,"(?i)node-fetch|axios|undici|^node"),"app: Node.js", match(ua,"(?i)go-http-client|resty"),"app: Go",
    match(ua,"(?i)^ruby|faraday|httparty"),"app: Ruby", match(ua,"(?i)restsharp|dotnet"),"app: .NET",
    match(ua,"(?i)^(composer|pip|uv|poetry|npm|yarn|pnpm|cargo)/|apache-maven|gradle|nuget"),"dev: package manager",
    match(ua,"(?i)^(docker|containerd|podman|skopeo)|kubectl|kubelet|helm/|terraform|ansible"),"infra: containers / automation",
    match(ua,"(?i)aws-cli|aws-sdk|boto|azsdk|gcloud"),"infra: cloud SDK",
    match(ua,"(?i)debian apt|apt-http|urlgrabber|yum|libdnf|zypp|apk-tools|uclient-fetch|opkg"),"os: package manager",
    match(ua,"(?i)windows-update-agent|microsoft-cryptoapi|microsoft bits"),"os: Windows services",
    match(ua,"(?i)prometheus|grafana|zabbix|nagios|datadog|filebeat|telegraf|splunk"),"infra: monitoring",
    match(ua,"(?i)sqlmap|nikto|nmap|masscan|zgrab|nuclei|acunetix|wpscan|dirbuster|gobuster|feroxbuster|ffuf|wfuzz|hydra|httpx|openvas|nessus|burp"),"ATTACK TOOL",
    match(ua,"(?i)powershell|winhttp|certutil|mshta|curl/|wget|libwww-perl"),"script / command line",
    ua="(none)" OR len(ua)<15,"empty or very short",
    match(ua,"(?i)mozilla"),"browser", true(),"other")
| rex field=ua "(?<tool_version>(?i:WordPress|GuzzleHttp|Java|Apache-HttpClient|okhttp|python-requests|curl|Wget|Go-http-client|Composer|PowerShell|aws-cli|docker|git)/[\w.]+)"
| eval eol=case(match(ua,"Windows NT (5\.|6\.0|6\.1|6\.2)"),"end-of-life Windows", match(ua,"MSIE |Trident/"),"Internet Explorer",
                match(ua,"(?i)java/1\.[0-7]\.|python-urllib/2|curl/7\.[0-4]\d\."),"old client library", true(),null())
| where kind!="browser" OR isnotnull(eol)
| eval src_port=mvindex(src_port,0,19), unique_to_host=if(ua_hosts=1,"yes","no")
| table src_ip src_bunit src_category src_port kind tool_version eol unique_to_host dest_ip dest_port dest_bunit status count first last http_user_agent
| convert ctime(first) ctime(last) | sort kind src_ip
```
A `WordPress/x.y; https://site` user agent gives the WordPress version and site URL of the
host that sent it. `script / command line` to a rare site with `unique_to_host=yes` is a
download cradle; `ATTACK TOOL` from an internal address is never normal outside your scanner.

### A1.6 WordPress plugins and themes; JavaScript library versions

```spl
| tstats summariesonly=t count values(Web.src_bunit) as src_bunit
  from datamodel=Web.Web
  where Web.status=200 (Web.uri_path="*/wp-content/plugins/*" OR Web.uri_path="*/wp-content/themes/*")
  by Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path Web.uri_query fillnull_value="-"
| rename Web.* as *
| rex field=uri_path "/wp-content/(?<kind>plugins|themes)/(?<name>[^/]+)/"
| rex field=uri_query "ver=(?<ver>[\d.]+)"
| stats sum(count) as requests values(ver) as versions by dest_ip dest_port dest_bunit site kind name
| sort dest_ip kind name
```
```spl
| tstats summariesonly=t count from datamodel=Web.Web
  where Web.status=200 (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16) Web.uri_path="*.js"
    (Web.uri_path="*jquery*" OR Web.uri_path="*bootstrap*" OR Web.uri_path="*angular*" OR Web.uri_path="*vue*" OR Web.uri_path="*react*"
     OR Web.uri_path="*moment*" OR Web.uri_path="*lodash*" OR Web.uri_path="*ckeditor*" OR Web.uri_path="*tinymce*" OR Web.uri_path="*swagger-ui*")
  by Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path
| rename Web.* as *
| rex field=uri_path "(?i)(?<lib>jquery(?:[.-]ui)?|bootstrap|angular|vue|react(?:-dom)?|moment|lodash|ckeditor|tinymce|swagger-ui)[^/]*?[-./@]v?(?<ver>\d+\.\d+(?:\.\d+)?)"
| where isnotnull(ver)
| eval lib=lower(lib), flag=case(lib="jquery" AND match(ver,"^(1\.|2\.|3\.[0-4]\.)"),"jQuery older than 3.5 (XSS)",
       lib="angular" AND match(ver,"^1\."),"AngularJS 1.x (end of life)", lib="bootstrap" AND match(ver,"^(2\.|3\.[0-3]\.)"),"old Bootstrap (XSS)", true(),null())
| stats sum(count) as requests values(flag) as flag by dest_ip dest_port dest_bunit site lib ver | sort dest_ip lib
```

### A1.7 Exposed files and debug pages that answered 200

```spl
| tstats summariesonly=t count values(Web.src_ip) as src_ip values(Web.src_bunit) as src_bunit values(Web.src_port) as src_port
    values(Web.http_content_type) as ctype min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where Web.status=200 (Web.uri_path="*/.env*" OR Web.uri_path="*/.git/*" OR Web.uri_path="*/.svn/*" OR Web.uri_path="*/.DS_Store"
     OR Web.uri_path="*/.htpasswd" OR Web.uri_path="*/.aws/*" OR Web.uri_path="*/.ssh/*" OR Web.uri_path="*id_rsa*" OR Web.uri_path="*/.npmrc"
     OR Web.uri_path="*.bak" OR Web.uri_path="*.old" OR Web.uri_path="*.swp" OR Web.uri_path="*.sql" OR Web.uri_path="*.sql.gz"
     OR Web.uri_path="*.tar.gz" OR Web.uri_path="*.7z" OR Web.uri_path="*/web.config" OR Web.uri_path="*/WEB-INF/*" OR Web.uri_path="*wp-config*"
     OR Web.uri_path="*docker-compose*" OR Web.uri_path="*/appsettings*.json" OR Web.uri_path="*composer.json" OR Web.uri_path="*composer.lock"
     OR Web.uri_path="*/package.json" OR Web.uri_path="*/storage/logs/*" OR Web.uri_path="*/server-status*" OR Web.uri_path="*/server-info*"
     OR Web.uri_path="*phpinfo*" OR Web.uri_path="*/actuator/*" OR Web.uri_path="*heapdump*" OR Web.uri_path="*/elmah.axd" OR Web.uri_path="*/trace.axd"
     OR Web.uri_path="*/_cat/*" OR Web.uri_path="*/telescope*" OR Web.uri_path="*/_profiler*" OR Web.uri_path="*/nginx_status*" OR Web.uri_path="*/debug*")
  by Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path fillnull_value="-"
| rename Web.* as *
| eval p=lower(uri_path)
| eval exposure=case(
    match(p,"/\.(env|git|svn|aws|ssh|npmrc|htpasswd|ds_store)|id_rsa"),"secrets / source code",
    match(p,"\.(bak|old|swp|sql|sql\.gz|tar\.gz|7z)$"),"backup / dump",
    match(p,"web\.config|web-inf|wp-config|docker-compose|appsettings|composer\.|package\.json"),"config / dependency file",
    match(p,"/storage/logs/"),"application log", true(),"debug / status page")
| eval verdict=if(match(exposure,"secrets|backup|config|log") AND isnotnull(mvfind(ctype,"(?i)text/html")),"200 but HTML (probably a custom error page)","EXPOSED")
| eval from=if(mvcount(mvfilter(NOT match(src_ip,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")))>0,"EXTERNAL","internal only")
| eval src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort exposure - count
```
An answered `.env` gives away `APP_KEY`, database and mail passwords: treat `EXPOSED` +
`EXTERNAL` as an incident and rotate the secrets.

### A1.8 New web listeners and new paths between business units (run daily)

```spl
| tstats summariesonly=t min(_time) as first_seen max(_time) as last_seen values(Web.src_ip) as src_ip
    values(Web.src_bunit) as src_bunit values(Web.server) as server values(Web.site) as sites
  from datamodel=Web.Web
  where earliest=-1d@d latest=@d (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
    (Web.status=2* OR Web.status=3* OR Web.status=401 OR Web.status=403)
  by Web.dest_ip Web.dest_port Web.dest_bunit fillnull_value="-"
| rename Web.* as *
| eval src_ip=mvindex(src_ip,0,49)
| inputlookup append=t web_listeners.csv
| stats min(first_seen) as first_seen max(last_seen) as last_seen values(src_ip) as src_ip values(src_bunit) as src_bunit
        values(server) as server values(sites) as sites by dest_ip dest_port dest_bunit
| outputlookup web_listeners.csv
| where first_seen>=relative_time(now(),"-1d@d")
| convert ctime(first_seen) ctime(last_seen)
```
```spl
| tstats summariesonly=t min(_time) as first_seen max(_time) as last_seen count values(Web.src_port) as src_port values(Web.status) as status
  from datamodel=Web.Web
  where earliest=-1d@d latest=@d (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit fillnull_value="-"
| rename Web.* as *
| where src_bunit!=dest_bunit
| eval src_port=mvindex(src_port,0,19)
| inputlookup append=t web_bunit_pairs.csv
| stats min(first_seen) as first_seen max(last_seen) as last_seen sum(count) as count values(src_port) as src_port values(status) as status
        by src_ip src_bunit dest_ip dest_port dest_bunit
| outputlookup web_bunit_pairs.csv
| where first_seen>=relative_time(now(),"-1d@d")
| convert ctime(first_seen) ctime(last_seen) | sort - count
```
Seed both once over 30 days (change `earliest`). A workstation talking to another unit's
server for the first time is a cheap lateral-movement signal.

## A2. Attacks

### A2.1 Attack classifier (URL, POST body, user agent) with the result from `status`

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.url="*../*" OR Web.url="*%2e%2e*" OR Web.url="*%252e*" OR Web.url="*select*" OR Web.url="*union*" OR Web.url="*sleep*"
      OR Web.url="*waitfor*" OR Web.url="*information_schema*" OR Web.url="*xp_cmdshell*" OR Web.url="*script*" OR Web.url="*javascript:*"
      OR Web.url="*onerror*" OR Web.url="*alert*" OR Web.url="*jndi*" OR Web.url="*%24%7b*" OR Web.url="*${*" OR Web.url="*{{*"
      OR Web.url="*/etc/passwd*" OR Web.url="*win.ini*" OR Web.url="*/proc/self*" OR Web.url="*php://*" OR Web.url="*file://*"
      OR Web.url="*gopher://*" OR Web.url="*=http*" OR Web.url="*169.254.169.254*" OR Web.url="*cmd=*" OR Web.url="*exec*"
      OR Web.url="*wget*" OR Web.url="*curl*" OR Web.url="*/bin/*" OR Web.url="*powershell*" OR Web.url="*whoami*" OR Web.url="*%7c*" OR Web.url="*%60*"
      OR Web.url="*classLoader*" OR Web.url="*ognl*" OR Web.url="*memberaccess*"
      OR Web.form_data="*select*" OR Web.form_data="*union*" OR Web.form_data="*sleep*" OR Web.form_data="*script*" OR Web.form_data="*jndi*"
      OR Web.form_data="*${*" OR Web.form_data="*{{*" OR Web.form_data="*../*" OR Web.form_data="*/etc/passwd*" OR Web.form_data="*=http*"
      OR Web.form_data="*eval*" OR Web.form_data="*base64_decode*" OR Web.form_data="*system(*" OR Web.form_data="*passthru*"
      OR Web.form_data="*shell_exec*" OR Web.form_data="*cmd*" OR Web.form_data="*whoami*" OR Web.form_data="*wget*" OR Web.form_data="*curl*"
      OR Web.form_data="*powershell*" OR Web.form_data="*/bin/*" OR Web.form_data="*ENTITY*" OR Web.form_data="*rO0AB*" OR Web.form_data="*aced0005*"
      OR Web.http_user_agent="*() {*" OR Web.http_user_agent="*jndi*" OR Web.http_user_agent="*${*" OR Web.http_user_agent="*<script*")
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.http_method Web.uri_path Web.uri_query Web.form_data Web.http_user_agent Web.status fillnull_value="-"
| rename Web.* as *
| eval raw=uri_path." ".uri_query." ".form_data
| eval u=lower(urldecode(urldecode(replace(raw,"\+"," ")))), ua=lower(http_user_agent)
| eval attack=mvappend(
    if(match(u."|".ua,"\$\{.{0,30}(jndi|lower:|upper:|env:|sys:|::-)"),"log4shell",null()),
    if(match(u,"union(\s|/\*.*?\*/)+(all\s+)?select|select\s.+\sfrom\s|sleep\(\s*\d|benchmark\(|waitfor\s+delay|information_schema|xp_cmdshell|'\s*(or|and)\s+'?\d+'?\s*=\s*'?\d"),"sqli",null()),
    if(match(u,"<script|javascript:|on(error|load|mouseover|focus)\s*=|<svg[^>]*on|<img[^>]*on|alert\(|document\.(cookie|domain)"),"xss",null()),
    if(match(u,"\.\.[/\x5c]|/etc/(passwd|shadow)|win\.ini|boot\.ini|/proc/self/"),"traversal_lfi",null()),
    if(match(u,"(php|file|expect|data|zip|phar|gopher|dict|jar)://"),"wrapper_include",null()),
    if(match(u,"169\.254\.169\.254|metadata\.google\.internal|=\s*https?://(127\.|localhost|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"),"ssrf",null()),
    if(match(u,"(^|[?& ])[a-z_]*(url|uri|file|page|path|redirect|next|return|dest|target|include|template)=\s*(https?|ftp)://"),"rfi_open_redirect",null()),
    if(match(u,"(;|\||&&|`|\$\()\s*(id|whoami|uname|cat|ls|wget|curl|nc|ncat|bash|sh|python|perl|ping|nslookup|powershell|cmd)\b|/bin/(ba)?sh|cmd\.exe"),"cmd_injection",null()),
    if(match(u,"eval\(|base64_decode\(|assert\(|system\(|passthru|shell_exec|proc_open|popen\(|wscript\.shell|getruntime\(|processbuilder"),"code_injection",null()),
    if(match(u,"<!entity|<!doctype[^>]*\[|system\s+[\"'](file|http|ftp)"),"xxe",null()),
    if(match(raw,"rO0AB|aced0005") OR match(u,"o:\d+:\"[a-z_\x5c]+\":\d+:\{"),"deserialization",null()),
    if(match(ua,"\(\)\s*\{"),"shellshock",null()),
    if(match(u,"class\.module\.classloader|%\{|ognl|@java\.lang|#_memberaccess"),"ognl_spring",null()),
    if(match(u,"\{\{.{0,40}(\*|config|self|__class__|request)|<%="),"ssti",null()))
| where isnotnull(attack)
| eval result=case(match(status,"^2"),"SUCCESS 2xx", match(status,"^5"),"server error 5xx", match(status,"^3"),"redirect 3xx",
                   match(status,"^40[13]$"),"denied 401/403", true(),"rejected / not found")
| outputlookup web_attack_hits.csv
| stats sum(count) as hits values(attack) as attack values(result) as result values(status) as status values(http_method) as methods
        values(src_port) as src_port values(http_user_agent) as ua values(uri_path) as sample_path
        min(first) as first max(last) as last by src_ip src_bunit dest_ip dest_port dest_bunit site
| eval src_zone=if(match(src_ip,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"),"internal","external")
| eval src_port=mvindex(src_port,0,19), sample_path=mvindex(sample_path,0,4)
| convert ctime(first) ctime(last) | sort - result - hits
```
`web_attack_hits.csv` keeps every hit (full query and body) for A2.3, A6 and Part H.
Read `SUCCESS 2xx` and `server error 5xx` first. A normal page also answers 200 to a
harmless parameter, so open the row: a 200 on `/etc/passwd`, a `cmd=` or a `union select`
is the real thing. `src_zone=internal` = a compromised host or an unannounced test.

### A2.2 Technology-specific attacks (Laravel, PHP, Tomcat, Spring, Struts, nginx, Apache, IIS, Node, Python, GraphQL)

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.uri_path="*/_ignition/*" OR Web.uri_path="*eval-stdin.php*" OR Web.uri_path="*/vendor/*" OR Web.uri_path="*/artisan"
     OR Web.uri_path="*.phtml" OR Web.uri_path="*.phar" OR Web.uri_path="*.pht" OR Web.uri_path="*.php5" OR Web.uri_path="*.php7"
     OR Web.uri_path="*.php.*" OR Web.uri_path="*.php~" OR Web.uri_path="*.php/*" OR Web.uri_path="*/php-cgi*" OR Web.uri_path="*/cgi-bin/*"
     OR Web.uri_query="*allow_url_include*" OR Web.uri_query="*auto_prepend_file*" OR Web.uri_query="*pearcmd*"
     OR Web.uri_query="*invokefunction*" OR Web.uri_query="*XDEBUG_SESSION*"
     OR Web.uri_path="*/manager/*" OR Web.uri_path="*/host-manager/*" OR Web.uri_path="*/examples/*" OR Web.uri_path="*..;*" OR Web.uri_path="*/;/*"
     OR Web.uri_path="*.jsp*" OR Web.uri_path="*.war" OR Web.uri_path="*.session" OR Web.uri_path="*/jolokia*" OR Web.uri_path="*/invoker/*"
     OR Web.uri_path="*/jmx-console*" OR Web.uri_path="*/actuator/*" OR Web.uri_path="*/h2-console*" OR Web.uri_path="*/functionRouter*"
     OR Web.uri_path="*/META-INF/*" OR Web.uri_path="*/druid/*" OR Web.uri_path="*/nacos/*" OR Web.uri_path="*/xxl-job*"
     OR Web.uri_path="*.action" OR Web.uri_path="*.do" OR Web.uri_query="*class.module*" OR Web.form_data="*class.module*"
     OR Web.uri_path="*/icons/*" OR Web.uri_path="*%2e*" OR Web.uri_path="*~1*" OR Web.uri_path="*::$DATA*" OR Web.uri_path="*Telerik*"
     OR Web.uri_path="*/_vti_bin/*" OR Web.uri_path="/~*" OR Web.uri_path="*%0d%0a*" OR Web.uri_path="*%00*" OR Web.uri_path="*%c0%af*"
     OR Web.uri_query="*unix:*" OR Web.uri_query="*%0d%0a*"
     OR Web.uri_query="*__proto__*" OR Web.form_data="*__proto__*" OR Web.uri_query="*[$ne]*" OR Web.uri_query="*[$gt]*" OR Web.uri_query="*$where*"
     OR Web.form_data="*[$ne]*" OR Web.form_data="*$where*" OR Web.uri_query="*__schema*" OR Web.form_data="*__schema*"
     OR Web.form_data="*IntrospectionQuery*" OR Web.uri_query="*eyJhbGciOiJub25l*" OR Web.form_data="*eyJhbGciOiJub25l*"
     OR Web.form_data="*role=admin*" OR Web.form_data="*is_admin=*" OR Web.form_data="*isAdmin=*" OR Web.uri_query="*__class__*"
     OR Web.form_data="*__class__*" OR Web.form_data="*__import__*" OR Web.uri_path="*/console" OR Web.uri_path="*/__debug__/*"
     OR Web.uri_path="*/graphiql*" OR Web.uri_path="*/_next/image*")
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.http_method Web.uri_path Web.uri_query Web.form_data Web.status fillnull_value="-"
| rename Web.* as *
| eval p=lower(uri_path), q=lower(uri_query), u=lower(urldecode(uri_path."?".uri_query."&".form_data)), m=upper(http_method)
| eval finding=case(
    match(p,"/_ignition/(execute-solution|health-check)"),"Laravel: Ignition RCE (CVE-2021-3129)",
    match(p,"vendor/phpunit/.*eval-stdin"),"PHP: PHPUnit eval-stdin RCE (CVE-2017-9841)",
    match(u,"allow_url_include|auto_prepend_file"),"PHP: php-cgi argument injection (CVE-2012-1823 / CVE-2024-4577)",
    match(u,"pearcmd"),"PHP: pearcmd LFI to RCE", match(u,"invokefunction|think.app"),"PHP: ThinkPHP RCE",
    match(p,"\.(jpg|jpeg|png|gif|txt|ico|css)/[^/?]*\.php"),"PHP + nginx: image executed as PHP (path-info)",
    match(p,"\.(phtml|phar|pht|php[3457])$"),"PHP: alternate extension (upload filter bypass)",
    match(p,"\.php(\.(bak|old|orig|save|swp|txt)|~)$"),"PHP: source backup readable",
    match(p,"/vendor/.*\.(php|json|lock|md|xml|yml)$|/artisan$"),"PHP / Laravel: source and dependency files",
    match(u,"xdebug_session"),"PHP: Xdebug remote debugging", match(p,"/(php-cgi|cgi-bin/php)"),"PHP: php-cgi binary reachable",
    m="PUT" AND match(p,"\.jspx?(/|%20|::\$data)?$"),"Tomcat: PUT JSP upload (CVE-2017-12615)",
    m="PUT" AND match(p,"\.session$"),"Tomcat: partial PUT session file (CVE-2025-24813)",
    match(p,"/manager/(text|html)/(deploy|upload|undeploy)"),"Tomcat: manager WAR deploy",
    match(p,"\.\.;/|/;/"),"Tomcat behind proxy: ..;/ path trick",
    match(p,"/(manager|host-manager)/(html|text|status|jmxproxy)"),"Tomcat: manager access",
    match(p,"/examples/(servlets|jsp|websocket)"),"Tomcat: example apps",
    match(u,"class\.module\.classloader"),"Spring: Spring4Shell (CVE-2022-22965)",
    match(p,"/functionrouter"),"Spring: Cloud Function SpEL (CVE-2022-22963)",
    match(p,"/actuator/gateway/routes"),"Spring: Cloud Gateway injection (CVE-2022-22947)",
    match(p,"/actuator/(env|heapdump|jolokia|loggers|shutdown|threaddump|mappings|configprops|httptrace|logfile)"),"Spring: sensitive actuator endpoint",
    match(p,"/jolokia"),"Java: Jolokia (JMX over HTTP)", match(p,"/h2-console"),"Java: H2 console",
    match(p,"/(invoker|jmx-console)"),"JBoss: management / invoker", match(p,"/druid/(index|login|websession|sql)"),"Java: Druid monitor",
    match(p,"/nacos/"),"Java: Nacos", match(p,"/xxl-job"),"Java: XXL-Job admin", match(p,"/meta-inf/"),"Java: META-INF read",
    match(p,"\.(action|do)$") AND match(u,"%\{|\$\{|ognl|#_memberaccess|redirect:|action:"),"Struts: OGNL injection",
    match(p,"\.war$"),"Java: WAR download",
    match(p,"/(cgi-bin|icons)/.*(\.%2e|%2e%2e|%%32%65)"),"Apache: 2.4.49/50 traversal / RCE (CVE-2021-41773 / 42013)",
    match(p,"^/[a-z0-9_-]+\.\./"),"nginx: alias traversal (missing trailing slash)",
    match(q,"unix:.*\|"),"Apache: mod_proxy SSRF (CVE-2021-40438)",
    match(p,"%c0%af|%c1%9c"),"overlong UTF-8 traversal", match(p,"%0d%0a") OR match(q,"%0d%0a"),"CRLF injection",
    match(p,"%00"),"null byte in path", match(p,"\*~\d|~\d\*|~\d\."),"IIS: short file name enumeration",
    match(p,"::\$data"),"IIS: ::$DATA source disclosure", match(p,"telerik\.web\.ui\.(webresource|dialoghandler)"),"IIS: Telerik UI deserialization",
    match(p,"/_vti_bin/"),"IIS: FrontPage / SharePoint files", match(p,"/cgi-bin/(printenv|test-cgi|env\.cgi)"),"Apache: CGI test scripts",
    match(p,"^/~[a-z0-9_.-]+"),"Apache: /~user enumeration",
    match(u,"__proto__|constructor(\[|\.)prototype"),"Node.js: prototype pollution",
    match(u,"\[\$(ne|gt|gte|lt|regex|in|nin|exists)\]|\$where"),"MongoDB: NoSQL operator injection",
    match(u,"eyjhbgcioijub25l"),"API: JWT with alg=none", match(u,"__schema|introspectionquery"),"GraphQL: schema dump",
    match(u,"__class__|__globals__|__import__|__subclasses__"),"Python: template / object injection",
    match(u,"(^|&|\?)(role=admin|is_?admin=(1|true))"),"API: mass assignment (privilege field)",
    match(p,"/_next/image") AND match(u,"url=https?(:|%3a)//"),"Next.js: image optimizer as proxy (SSRF)",
    match(p,"/console$"),"Python: Werkzeug console", match(p,"/__debug__/"),"Django: debug toolbar", match(p,"/graphiql"),"GraphQL: IDE exposed")
| where isnotnull(finding)
| eval result=case(match(status,"^2"),"SUCCESS 2xx", match(status,"^5"),"server error 5xx", match(status,"^3"),"redirect 3xx",
                   match(status,"^40[13]$"),"denied 401/403", true(),"rejected / not found")
| stats sum(count) as hits values(finding) as finding values(result) as result values(status) as status values(http_method) as methods
        values(src_port) as src_port values(uri_path) as sample_path min(first) as first max(last) as last
        by src_ip src_bunit dest_ip dest_port dest_bunit site
| eval src_port=mvindex(src_port,0,19), sample_path=mvindex(sample_path,0,4)
| convert ctime(first) ctime(last) | sort - result - hits
```
`..;/` reaches `/manager/html` when nginx or Apache in front blocks `/manager` but Tomcat
behind it normalises the path differently. Add paths from current advisories for the
products you found in A1.3.

### A2.3 After the attack: what the attacker did next that worked

```spl
| tstats summariesonly=t count values(Web.http_method) as methods values(Web.status) as status values(Web.src_port) as src_port
    min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where [| inputlookup web_attack_hits.csv | dedup src_ip | rename src_ip as Web.src_ip | fields Web.src_ip]
    (Web.status=2* OR Web.status=3*)
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path fillnull_value="-"
| rename Web.* as *
| eval script=if(match(lower(uri_path),"\.(php\d?|phtml|aspx?|ashx|asmx|jspx?|cfm|cgi|pl)$"),"yes","no")
| eval post=if(isnotnull(mvfind(methods,"POST|PUT")),"yes","no")
| where script="yes" OR post="yes"
| eval src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort src_ip first
```
A POST to a script the attacker never used before the attack, answered 200, is the
drop-and-use of a webshell. Then run H2 for the outbound proof.

### A2.4 Unusual HTTP methods and open-proxy tests

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port values(Web.status) as status values(Web.uri_path) as paths
    min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.http_method!=GET Web.http_method!=POST Web.http_method!=HEAD) OR Web.uri_path="http://*" OR Web.uri_path="https://*"
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.http_method fillnull_value="-"
| rename Web.* as *
| eval m=upper(http_method)
| eval meaning=case(
    isnotnull(mvfind(paths,"^https?://")) OR m="CONNECT","proxy request (open-proxy test)",
    m="PUT" OR m="DELETE" OR m="PATCH","write method (normal for REST APIs only)", m="OPTIONS","method discovery",
    m="TRACE" OR m="TRACK","cross-site tracing test", m="DEBUG","ASP.NET debug probe",
    match(m,"^(PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK|SEARCH)$"),"WebDAV",
    true(),"non-standard method (fuzzing or another protocol on a web port)")
| eval accepted=if(isnotnull(mvfind(status,"^2")),"YES","no"), src_port=mvindex(src_port,0,19), paths=mvindex(paths,0,4)
| convert ctime(first) ctime(last) | sort - accepted - count
```
`accepted=YES` on PUT / DELETE / WebDAV to a plain website, or on a proxy request, is a
server that lets strangers write files or relay traffic.

### A2.5 Scanners by behaviour (error ratio)

```spl
| tstats summariesonly=t count dc(Web.uri_path) as paths values(Web.dest_ip) as dest_ip values(Web.dest_port) as dest_port
    values(Web.dest_bunit) as dest_bunit values(Web.src_port) as src_port
  from datamodel=Web.Web
  by _time span=10m Web.src_ip Web.src_bunit Web.status
| rename Web.* as *
| eval err=if(match(status,"^4"),count,0), ok=if(match(status,"^2"),count,0)
| stats sum(count) as requests sum(err) as errors sum(ok) as found max(paths) as paths values(dest_ip) as dest_ip
        values(dest_port) as dest_port values(dest_bunit) as dest_bunit values(src_port) as src_port by _time src_ip src_bunit
| eval error_pct=round(errors*100/requests)
| where requests>=100 AND error_pct>=50
| eval src_port=mvindex(src_port,0,19)
| sort - requests
```
`found` is what the scanner discovered (the 200s among the 404s): check those paths.

### A2.6 Login brute force and spraying, with success

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port
  from datamodel=Web.Web
  where Web.http_method=POST (Web.uri_path="*login*" OR Web.uri_path="*signin*" OR Web.uri_path="*logon*" OR Web.uri_path="*auth*"
     OR Web.uri_path="*/token*" OR Web.uri_path="*/session*" OR Web.uri_path="*xmlrpc.php" OR Web.uri_path="*j_security_check"
     OR Web.uri_path="*/owa/auth.owa" OR Web.uri_path="*/remote/logincheck")
  by _time span=10m Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path Web.form_data Web.status fillnull_value="-"
| rename Web.* as *
| eval f=urldecode(replace(form_data,"\+"," "))
| rex field=f "(?i)(?:^|&)(?:user(?:name)?|login|email|uname|log|j_username|account|usr|userid)=(?<username>[^&]+)"
| eval denied=if(match(status,"^(401|403|429)$"),count,0), s200=if(status="200",count,0), s302=if(match(status,"^30[1237]$"),count,0)
| stats sum(count) as attempts sum(denied) as denied sum(s200) as answered_200 sum(s302) as redirected dc(username) as users
        values(username) as sample_users values(eval(if(match(status,"^30[1237]$"),username,null()))) as users_redirected
        values(status) as status values(src_port) as src_port by _time src_ip src_bunit dest_ip dest_port dest_bunit site uri_path
| where attempts>=20 OR users>=10
| eval pattern=if(users>=10,"spraying (many users)","brute force (few users)")
| eval likely_success=if(redirected>0 AND (denied>0 OR answered_200>redirected*5),"YES - a different answer appeared","no")
| eval sample_users=mvindex(sample_users,0,9), src_port=mvindex(src_port,0,19)
| sort - likely_success - attempts
```
Most forms answer 200 for a wrong password and 302 for a correct one; APIs answer 401 then
200. `users_redirected` names the accounts that got the different answer: reset them.

### A2.7 Access-control bypass: same resource denied, then allowed

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
    (Web.status=401 OR Web.status=403 OR Web.status=2*)
    (Web.uri_path="*admin*" OR Web.uri_path="*manager*" OR Web.uri_path="*console*" OR Web.uri_path="*actuator*" OR Web.uri_path="*/api/*"
     OR Web.uri_path="*internal*" OR Web.uri_path="*private*" OR Web.uri_path="*config*" OR Web.uri_path="*debug*" OR Web.uri_path="*status*")
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.http_method Web.uri_path Web.status
| rename Web.* as *
| eval norm=lower(urldecode(uri_path))
| eval norm=replace(replace(replace(replace(norm,";[^/]*",""),"/\.(/|$)","/"),"/+","/"),"(\.json|\.css|\.js|/|%20|\?)$","")
| stats values(eval(if(match(status,"^40[13]$"),uri_path,null()))) as denied_as values(eval(if(match(status,"^2"),uri_path,null()))) as allowed_as
        values(eval(if(match(status,"^2"),http_method,null()))) as allowed_methods values(src_port) as src_port
        min(first) as first max(last) as last by src_ip src_bunit dest_ip dest_port dest_bunit site norm
| where isnotnull(denied_as) AND isnotnull(allowed_as)
| eval trick=if(mvcount(mvdedup(mvappend(denied_as,allowed_as)))>1,"different spelling of the path got through","same path: denied then allowed (login, or method change)")
| eval src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort - trick
```
Catches `/admin` = 403 but `/admin/`, `/admin;x`, `/Admin`, `/admin.json`, `//admin` = 200.
A normal login gives the second kind of row; the first kind is a filter bypass.

### A2.8 Paths that started to exist (404 before, 200 now)

```spl
| tstats summariesonly=t count values(Web.src_ip) as src_ip values(Web.src_bunit) as src_bunit values(Web.src_port) as src_port
    values(Web.http_method) as methods min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16) (Web.status=404 OR Web.status=200)
    (Web.uri_path="*.php" OR Web.uri_path="*.phtml" OR Web.uri_path="*.jsp" OR Web.uri_path="*.jspx" OR Web.uri_path="*.aspx"
     OR Web.uri_path="*.ashx" OR Web.uri_path="*.asp" OR Web.uri_path="*.cgi" OR Web.uri_path="*.war")
  by Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path Web.status
| rename Web.* as *
| stats min(eval(if(status="404",first,null()))) as first_404 max(eval(if(status="404",last,null()))) as last_404
        min(eval(if(status="200",first,null()))) as first_200 values(eval(if(status="200",src_ip,null()))) as src_ip
        values(eval(if(status="200",src_bunit,null()))) as src_bunit values(eval(if(status="200",src_port,null()))) as src_port
        values(eval(if(status="200",methods,null()))) as methods by dest_ip dest_port dest_bunit site uri_path
| where isnotnull(first_404) AND isnotnull(first_200) AND first_200>first_404
| eval hours_after=round((first_200-first_404)/3600,1), callers=mvcount(src_ip), src_port=mvindex(src_port,0,19)
| where callers<=3
| convert ctime(first_404) ctime(last_404) ctime(first_200) | sort - first_200
```
A script name that scanners used to get 404 for, and that now answers 200 to one or two
clients, was created on the server after those scans: the birth of a webshell. Run over
7 to 30 days; deployments also create files, so check the date against your releases.

### A2.9 Application errors caused by fuzzing (5xx by client and path)

```spl
| tstats summariesonly=t count dc(Web.uri_query) as distinct_queries values(Web.src_port) as src_port values(Web.status) as status
    values(Web.http_method) as methods
  from datamodel=Web.Web
  where Web.status=5* (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path
| rename Web.* as *
| eventstats dc(src_ip) as clients_with_errors by dest_ip site uri_path
| where count>=10 AND (distinct_queries>=5 OR clients_with_errors<=2)
| eval src_port=mvindex(src_port,0,19) | sort - distinct_queries
```
One client getting 500s on one path with many different parameters is feeling for an
injection. Many clients with the same 500 is a broken page (tell the owners; 502 / 503 /
504 mean the backend is down or overloaded).

### A2.10 Blind SQL injection confirmed by response time

```spl
| tstats summariesonly=t count max(Web.duration) as max_dur values(Web.src_port) as src_port values(Web.status) as status
    min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.uri_query="*sleep*" OR Web.uri_query="*waitfor*" OR Web.uri_query="*pg_sleep*" OR Web.uri_query="*benchmark*"
     OR Web.form_data="*sleep*" OR Web.form_data="*waitfor*" OR Web.form_data="*pg_sleep*" OR Web.form_data="*benchmark*")
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path Web.uri_query Web.form_data fillnull_value="-"
| rename Web.* as *
| eval u=lower(urldecode(urldecode(replace(uri_query." ".form_data,"\+"," "))))
| rex field=u "(?:sleep\(|pg_sleep\(|waitfor\s+delay\s+'0:0:)\s*(?<asked_sec>\d+)"
| where asked_sec>0
| eval took_sec=round(max_dur/1000,1)
| eval verdict=if(took_sec>=asked_sec AND took_sec<asked_sec*3+5,"CONFIRMED - response waited","no delay")
| stats sum(count) as tries values(verdict) as verdict max(took_sec) as max_took_sec values(asked_sec) as asked_sec values(status) as status
        values(src_port) as src_port min(first) as first max(last) as last by src_ip src_bunit dest_ip dest_port dest_bunit site uri_path
| eval src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort - verdict - tries
```
`/1000` assumes `duration` is in milliseconds; use `/1000000` for microseconds.

### A2.11 Upload followed by execution

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port
  from datamodel=Web.Web
  where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16) (Web.status=2* OR Web.status=3*)
    ((Web.http_method=POST Web.http_content_type="multipart/form-data*") OR Web.http_method=PUT
     OR (Web.http_method=GET (Web.uri_path="*/upload*" OR Web.uri_path="*/files/*" OR Web.uri_path="*/media/*" OR Web.uri_path="*/storage/*"
         OR Web.uri_path="*/images/*" OR Web.uri_path="*/img/*" OR Web.uri_path="*/tmp/*" OR Web.uri_path="*/attachments/*" OR Web.uri_path="*/assets/*")))
  by _time span=1m Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.http_method Web.uri_path
| rename Web.* as *
| eval is_upload=if(http_method!="GET",1,0)
| eval is_exec=if(http_method="GET" AND match(lower(uri_path),"\.(php\d?|phtml|phar|pht|jspx?|aspx?|ashx|cgi|pl|py|sh|war)$"),1,0)
| where is_upload=1 OR is_exec=1
| stats min(eval(if(is_upload=1,_time,null()))) as upload_time max(eval(if(is_exec=1,_time,null()))) as exec_time
        values(eval(if(is_upload=1,uri_path,null()))) as uploaded_to values(eval(if(is_exec=1,uri_path,null()))) as executed
        values(src_port) as src_port by src_ip src_bunit dest_ip dest_port dest_bunit site
| where exec_time>=upload_time AND exec_time-upload_time<=3600
| eval minutes_between=round((exec_time-upload_time)/60), src_port=mvindex(src_port,0,19)
| convert ctime(upload_time) ctime(exec_time) | sort minutes_between
```
If `http_content_type` in your model is the response type, remove that condition.

### A2.12 ID enumeration (IDOR, scraping)

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port
  from datamodel=Web.Web
  where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16) Web.status=2*
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path
| rename Web.* as *
| rex field=uri_path "^(?<base>.*/)(?<id>\d{1,12})(?<tail>/[^/]*)?$"
| where isnotnull(id)
| stats dc(id) as ids_returned min(id) as lowest max(id) as highest sum(count) as requests values(src_port) as src_port
        by src_ip src_bunit dest_ip dest_port dest_bunit site base tail
| where ids_returned>=100
| eval walk_pct=round(ids_returned*100/(highest-lowest+1)), src_port=mvindex(src_port,0,19) | sort - ids_returned
```
Only 2xx is counted, so `ids_returned` is the number of records the client really got.

### A2.13 Host header anomalies

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port values(Web.status) as status
  from datamodel=Web.Web
  where NOT (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site fillnull_value="-"
| rename Web.* as *
| eventstats dc(site) as sites_tried by src_ip dest_ip
| eval h=lower(replace(site,":\d+$",""))
| eval why=mvappend(
    if(sites_tried>=20,"vhost brute force (".sites_tried." names)",null()),
    if(match(h,"^(localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)"),"internal address in Host header",null()),
    if(match(h,"\.(local|internal|intra|lan|corp|svc|cluster\.local)$"),"internal name asked from the internet",null()),
    if(h="-","no Host header",null()),
    if(match(h,"[^a-z0-9.\-\[\]:_]"),"unexpected characters in Host header",null()))
| where isnotnull(why)
| stats sum(count) as requests values(why) as why values(eval(if(match(status,"^2"),site,null()))) as hosts_answered_200
        values(site) as hosts_sent values(status) as status values(src_port) as src_port by src_ip src_bunit dest_ip dest_port dest_bunit
| eval hosts_sent=mvindex(hosts_sent,0,9), src_port=mvindex(src_port,0,19) | sort - requests
```
`hosts_answered_200` lists hidden virtual hosts (admin, staging) that outsiders can open
by guessing the name.

### A2.14 SSRF that worked (a server calls metadata or internal admin APIs)

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port values(Web.http_user_agent) as ua values(Web.status) as status
    values(Web.uri_path) as paths min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.dest_ip=169.254.169.254 OR Web.site="169.254.169.254*" OR Web.site="metadata.google.internal*"
     OR Web.uri_path="/latest/meta-data*" OR Web.uri_path="/latest/user-data*" OR Web.uri_path="/computeMetadata/*" OR Web.uri_path="/metadata/instance*"
     OR ([| tstats summariesonly=t count from datamodel=Web.Web
            where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
            by Web.dest_ip | rename Web.dest_ip as Web.src_ip | fields Web.src_ip]
         (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
         (Web.uri_path="/actuator*" OR Web.uri_path="/_cat/*" OR Web.uri_path="/_cluster/*" OR Web.uri_path="/v1/kv/*" OR Web.uri_path="/v1/agent/*"
          OR Web.uri_path="*/containers/json*" OR Web.uri_path="/api/v1/namespaces*" OR Web.uri_path="/server-status*" OR Web.uri_path="/manager/*" OR Web.uri_path="/jolokia*")))
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site
| rename Web.* as *
| eval got_data=if(isnotnull(mvfind(status,"^2")),"YES","no"), src_port=mvindex(src_port,0,19), paths=mvindex(paths,0,5)
| convert ctime(first) ctime(last) | sort - got_data - count
```

### A2.15 Source-port anomalies (crafted traffic)

```spl
| tstats summariesonly=t count dc(Web.src_port) as distinct_src_ports min(Web.src_port) as min_port max(Web.src_port) as max_port
    values(Web.src_port) as src_port values(Web.dest_ip) as dest_ip values(Web.dest_port) as dest_port
    values(Web.dest_bunit) as dest_bunit values(Web.http_user_agent) as ua
  from datamodel=Web.Web by Web.src_ip Web.src_bunit
| rename Web.* as *
| where count>=200
| eval why=case(distinct_src_ports<=3,"same source port for everything (raw-socket scanner, replay)",
    max_port<1024,"only privileged source ports",
    max_port-min_port<200 AND distinct_src_ports>20,"source ports in a tiny range (custom tool)",
    distinct_src_ports*100/count<2,"very few connections for many requests (pipelining tool or tunnel)")
| where isnotnull(why)
| eval src_port=mvindex(src_port,0,19), ua=mvindex(ua,0,2) | sort - count
```

## A3. Webshells and tunnels through web servers

### A3.1 Scripts that only one or two clients use, mostly by POST

```spl
| tstats summariesonly=t count values(Web.src_ip) as src_ip values(Web.src_bunit) as src_bunit values(Web.src_port) as src_port
    values(Web.http_method) as methods values(Web.status) as status min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16) Web.status=200
    (Web.uri_path="*.php" OR Web.uri_path="*.phtml" OR Web.uri_path="*.asp" OR Web.uri_path="*.aspx" OR Web.uri_path="*.ashx"
     OR Web.uri_path="*.asmx" OR Web.uri_path="*.jsp" OR Web.uri_path="*.jspx" OR Web.uri_path="*.cfm" OR Web.uri_path="*.cgi")
  by Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path
| rename Web.* as *
| where mvcount(src_ip)<=2 AND count>=5 AND isnotnull(mvfind(methods,"POST"))
| eval only_post=if(mvcount(methods)=1,"yes","no")
| eval odd_dir=if(match(lower(uri_path),"/(uploads?|images?|img|tmp|temp|cache|files|media|static|aspnet_client|fonts|storage)/"),"yes","no")
| eval new_file=if(first>=relative_time(now(),"-7d"),"yes","no"), src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort - only_post - odd_dir - count
```
Run over 30 days. `only_post=yes` + `odd_dir=yes` is rarely legitimate.

### A3.2 Attacker commands (read them from the query and the POST body)

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
    (Web.form_data="*cmd*" OR Web.form_data="*command*" OR Web.form_data="*exec*" OR Web.form_data="*eval*" OR Web.form_data="*base64_decode*"
     OR Web.form_data="*system(*" OR Web.form_data="*passthru*" OR Web.form_data="*shell_exec*" OR Web.form_data="*Response.Write*"
     OR Web.form_data="*getRuntime*" OR Web.form_data="*z0=*" OR Web.form_data="*whoami*" OR Web.form_data="*ipconfig*" OR Web.form_data="*net+user*"
     OR Web.form_data="*uname*" OR Web.form_data="*/bin/sh*" OR Web.form_data="*cmd.exe*" OR Web.form_data="*powershell*"
     OR Web.uri_query="cmd=*" OR Web.uri_query="*&cmd=*" OR Web.uri_query="c=*" OR Web.uri_query="exec=*")
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path Web.uri_query Web.form_data Web.status fillnull_value="-"
| rename Web.* as *
| eval d=urldecode(urldecode(replace(uri_query."&".form_data,"\+"," ")))
| rex field=d max_match=5 "(?i)(?:^|&)(?:cmd|command|exec|c|z1|z2|code|run|shell)=(?<command>[^&]{1,300})"
| eval command=coalesce(command, substr(d,1,300)), ran=if(match(status,"^2"),"YES","no"), src_port=mvindex(src_port,0,19)
| table first last src_ip src_bunit src_port dest_ip dest_port dest_bunit site uri_path status ran command count
| convert ctime(first) ctime(last) | sort 0 dest_ip first
```
With `ran=YES` this is the attacker's command history on the server.

### A3.3 Web tunnels (reGeorg, Neo-reGeorg, Behinder, Godzilla)

```spl
| tstats summariesonly=t count values(Web.uri_query) as sample_q values(Web.http_content_type) as ctype
    values(Web.src_port) as src_port values(Web.status) as status min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16) Web.http_method=POST Web.status=200
    (Web.uri_path="*.php" OR Web.uri_path="*.aspx" OR Web.uri_path="*.ashx" OR Web.uri_path="*.jsp" OR Web.uri_path="*.jspx")
  by _time span=1h Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path
| rename Web.* as *
| eval regeorg=if(match(mvjoin(sample_q," "),"(?i)cmd=(connect|read|forward|disconnect)"),"yes","no")
| eval binary=if(isnotnull(mvfind(ctype,"(?i)octet-stream")),"yes","no")
| stats sum(count) as posts max(count) as max_per_hour values(regeorg) as regeorg values(binary) as binary values(src_port) as src_port
        min(first) as first max(last) as last by src_ip src_bunit dest_ip dest_port dest_bunit site uri_path
| where regeorg="yes" OR (binary="yes" AND posts>=50) OR max_per_hour>=500
| eval src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort - posts
```
Hundreds of POSTs per hour from one client to one script = a SOCKS tunnel into your
network through a webshell.

## A4. Credentials and secrets in clear text

### A4.1 Login forms that send passwords in clear text

```spl
| tstats summariesonly=t count values(Web.src_ip) as src_ip values(Web.src_bunit) as src_bunit values(Web.protocol_stack) as stack
    values(Web.status) as status min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where Web.http_method=POST (Web.form_data="*pass*" OR Web.form_data="*pwd*" OR Web.form_data="*secret*" OR Web.form_data="*token*"
     OR Web.form_data="*apikey*" OR Web.form_data="*api_key*" OR Web.form_data="*credential*")
  by Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path Web.form_data
| rename Web.* as *
| eval f=urldecode(replace(form_data,"\+"," "))
| rex field=f "(?i)(?:^|&)(?:user(?:name)?|login|email|uname|log|j_username|account|usr|userid)=(?<username>[^&]+)"
| rex field=f max_match=5 "(?i)(?:^|&)(?<secret_field>[a-z0-9_.-]*(?:pass|pwd|secret|token|api_?key|credential)[a-z0-9_.-]*)="
| where isnotnull(secret_field)
| stats sum(count) as posts dc(username) as accounts values(username) as sample_accounts values(secret_field) as fields
        values(src_ip) as src_ip values(src_bunit) as src_bunit values(stack) as stack values(status) as status
        min(first) as first max(last) as last by dest_ip dest_port dest_bunit site uri_path
| eval sample_accounts=mvindex(sample_accounts,0,4), n_src=mvcount(src_ip), src_ip=mvindex(src_ip,0,49)
| convert ctime(first) ctime(last) | sort - accounts
```
Every row is a form whose password is visible on the wire and in these logs. Passwords
are never printed. Fix: HTTPS on those sites; limit who can read `form_data` in Splunk.

### A4.2 Secrets in query strings

```spl
| tstats summariesonly=t count values(Web.src_ip) as src_ip values(Web.src_bunit) as src_bunit values(Web.dest_ip) as dest_ip
    values(Web.dest_port) as dest_port values(Web.dest_bunit) as dest_bunit min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.uri_query="*pass*" OR Web.uri_query="*pwd=*" OR Web.uri_query="*secret*" OR Web.uri_query="*token*" OR Web.uri_query="*api_key*"
     OR Web.uri_query="*apikey*" OR Web.uri_query="*access_key*" OR Web.uri_query="*AKIA*" OR Web.uri_query="*eyJ*" OR Web.uri_query="*session*"
     OR Web.uri_query="*sid=*" OR Web.uri_query="*key=*" OR Web.uri_query="*auth*")
  by Web.site Web.uri_path Web.uri_query fillnull_value="-"
| rename Web.* as *
| eval q=urldecode(uri_query)
| rex field=q max_match=10 "(?i)(?:^|[?&;])(?<secret_param>[a-z0-9_.-]*(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth|session|sid|key)[a-z0-9_.-]*)="
| eval secret_type=mvappend(if(match(q,"AKIA[0-9A-Z]{16}"),"aws_access_key",null()), if(match(q,"eyJ[\w-]{10,}\.eyJ[\w-]{10,}\."),"jwt",null()),
       if(isnotnull(secret_param),"param",null()))
| where isnotnull(secret_type)
| eval masked=replace(q,"(?i)((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth|session|sid|key)[a-z0-9_.-]*=)([^&]{0,3})[^&]*","\1\2***")
| eval masked=replace(replace(masked,"(AKIA[0-9A-Z]{4})[0-9A-Z]{12}","\1***"),"(eyJ[\w-]{6})[\w.-]+","\1***")
| stats sum(count) as hits values(secret_type) as types values(secret_param) as params values(masked) as sample values(src_ip) as src_ip
        values(src_bunit) as src_bunit values(dest_ip) as dest_ip values(dest_port) as dest_port values(dest_bunit) as dest_bunit
        min(first) as first max(last) as last by site uri_path
| eval sample=mvindex(sample,0,2), src_ip=mvindex(src_ip,0,49)
| convert ctime(first) ctime(last) | sort - hits
```
Values are masked to three characters. `auth` and `key` also match harmless names
(`author=`, `keyword=`): check `params`.

## A5. Outbound: downloads, destinations, C2, exfiltration

### A5.1 Downloads of programs and scripts

```spl
| tstats summariesonly=t count values(Web.src_ip) as src_ip values(Web.src_bunit) as src_bunit values(Web.src_port) as src_port
    values(Web.http_user_agent) as ua min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16) Web.http_method=GET (Web.status=200 OR Web.status=206)
    (Web.uri_path="*.exe" OR Web.uri_path="*.dll" OR Web.uri_path="*.scr" OR Web.uri_path="*.msi" OR Web.uri_path="*.ps1" OR Web.uri_path="*.bat"
     OR Web.uri_path="*.cmd" OR Web.uri_path="*.vbs" OR Web.uri_path="*.jse" OR Web.uri_path="*.hta" OR Web.uri_path="*.wsf" OR Web.uri_path="*.lnk"
     OR Web.uri_path="*.iso" OR Web.uri_path="*.img" OR Web.uri_path="*.jar" OR Web.uri_path="*.apk" OR Web.uri_path="*.elf" OR Web.uri_path="*.sh"
     OR Web.uri_path="*.py" OR Web.uri_path="*.bin" OR Web.http_content_type="*msdownload*" OR Web.http_content_type="*dosexec*"
     OR Web.http_content_type="*x-executable*" OR Web.http_content_type="*x-elf*" OR Web.http_content_type="*x-sh*")
  by Web.site Web.dest_ip Web.dest_port Web.dest_bunit Web.uri_path Web.http_content_type fillnull_value="-"
| rename Web.* as *
| eval domain=lower(replace(site,":\d+$","")), ext=lower(replace(uri_path,"^.*\.",""))
| search NOT domain IN ("*.windowsupdate.com","*.microsoft.com","*.office.com","*.adobe.com","*.google.com","*.gvt1.com")
| eval why=mvappend(
    if(match(domain,"^[\d.]+$"),"direct_ip",null()),
    if(match(http_content_type,"(?i)msdownload|dosexec|x-executable|x-elf") AND NOT match(ext,"^(exe|dll|scr|msi|elf|bin)$"),"type_mismatch",null()),
    if(isnotnull(mvfind(ua,"(?i)powershell|certutil|cryptoapi|bits|curl|wget|python|go-http|winhttp|mshta")),"script_or_lolbin_client",null()),
    if(mvcount(src_ip)<=2,"rare",null()), if(match(ext,"^(ps1|bat|cmd|vbs|jse|hta|wsf|lnk|sh)$"),"script",null()))
| where isnotnull(why)
| eval src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort - why
```
`type_mismatch` (a program served as `.jpg` / `.txt`) and `script_or_lolbin_client` from a
`rare` or `direct_ip` site are the downloader pattern.

### A5.2 Rare and suspicious destinations

```spl
| tstats summariesonly=t count values(Web.src_ip) as src_ip values(Web.src_bunit) as src_bunit values(Web.src_port) as src_port
    values(Web.http_method) as methods values(Web.status) as status values(Web.http_user_agent) as ua
    min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    NOT (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by Web.site Web.dest_ip Web.dest_port Web.dest_bunit Web.protocol_stack fillnull_value="-"
| rename Web.* as *
| eval d=lower(replace(site,":\d+$",""))
| eval why=mvappend(
    if(match(d,"^[\d.]+$") OR match(d,"^\[?[0-9a-f:]+\]?$"),"direct_ip",null()),
    if(NOT in(dest_port,"80","443","8080","8443","3128"),"odd_port",null()),
    if(dest_port="443" AND NOT match(protocol_stack,"(?i)ssl|tls"),"plain_http_on_443",null()),
    if(match(d,"ngrok|trycloudflare\.com|loca\.lt|localtunnel|serveo|pagekite|localhost\.run|bore\.pub|playit\.gg|portmap\.io|zrok"),"tunnel_service",null()),
    if(match(d,"pastebin\.com|paste\.ee|hastebin|rentry\.co|transfer\.sh|file\.io|gofile\.io|mega\.nz|temp\.sh|0x0\.st|catbox\.moe|bashupload"),"paste_fileshare",null()),
    if(match(d,"duckdns\.org|no-ip\.|ddns\.net|dynu\.|afraid\.org|hopto\.org|zapto\.org|sytes\.net|dyndns"),"dynamic_dns",null()),
    if(match(d,"api\.telegram\.org|webhook\.site|pipedream\.net|requestcatcher|interact\.sh|\.oast\.(pro|live|site|online|fun|me)|burpcollaborator|dnslog\.cn"),"webhook_oast",null()),
    if(match(d,"(^|\.)xn--"),"punycode",null()),
    if(match(d,"\.(zip|mov|top|xyz|tk|ml|ga|cf|gq|pw|icu|cyou|rest|click|link|buzz|monster|sbs)$"),"abused_tld",null()),
    if(match(d,"[a-z0-9]{25,}\.") OR len(d)>60,"random_or_long_name",null()),
    if(mvcount(src_ip)<=2,"rare (1-2 clients)",null()))
| where isnotnull(why) AND NOT (mvcount(why)=1 AND why="rare (1-2 clients)" AND count<20)
| eval src_port=mvindex(src_port,0,19), ua=mvindex(ua,0,2)
| convert ctime(first) ctime(last) | sort - count
```
Check how your `protocol_stack` marks TLS before trusting `plain_http_on_443`.
`webhook_oast` from a **server** usually means a blind injection worked.

### A5.3 First-seen sites (lookup, run daily)

```spl
| tstats summariesonly=t min(_time) as first_seen max(_time) as last_seen count values(Web.src_ip) as src_ip
    values(Web.dest_ip) as dest_ip values(Web.dest_port) as dest_port
  from datamodel=Web.Web
  where earliest=-1d@d latest=@d (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    NOT (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by Web.site
| eval domain=lower(replace('Web.site',":\d+$","")), src_ip=mvindex(src_ip,0,19)
| stats min(first_seen) as first_seen max(last_seen) as last_seen sum(count) as requests values(src_ip) as src_ip
        values(dest_ip) as dest_ip values(dest_port) as dest_port by domain
| inputlookup append=t web_domains_seen.csv
| stats min(first_seen) as first_seen max(last_seen) as last_seen sum(requests) as requests values(src_ip) as src_ip
        values(dest_ip) as dest_ip values(dest_port) as dest_port by domain
| outputlookup web_domains_seen.csv
| where first_seen>=relative_time(now(),"-1d@d")
| convert ctime(first_seen) ctime(last_seen) | sort - requests
```

### A5.4 Servers that browse the internet

```spl
| tstats summariesonly=t count values(Web.site) as sites values(Web.dest_ip) as dest_ip values(Web.dest_port) as dest_port
    values(Web.src_port) as src_port values(Web.status) as status values(Web.http_user_agent) as ua min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    NOT (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
    (Web.src_category="*server*"
     OR [| tstats summariesonly=t count from datamodel=Web.Web
            where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
            by Web.dest_ip | rename Web.dest_ip as Web.src_ip | fields Web.src_ip])
  by Web.src_ip Web.src_bunit Web.src_category fillnull_value="-"
| rename Web.* as *
| eval src_port=mvindex(src_port,0,19), sites=mvindex(sites,0,19)
| convert ctime(first) ctime(last) | sort - count
```
Expected: update servers, proxies, partner API calls. A webshell or RCE callback looks
exactly like this.

### A5.5 Hard-coded IPs (web traffic to an address no DNS answer pointed to)

Daily list of answer IPs:
```spl
index=stream sourcetype=stream:dns earliest=-1d@d latest=@d "host_addr{}"=*
| stats max(_time) as last by "host_addr{}" | rename "host_addr{}" as ip
| inputlookup append=t dns_answer_ips.csv
| stats max(last) as last by ip | where last>=relative_time(now(),"-30d")
| outputlookup dns_answer_ips.csv
```
```spl
| tstats summariesonly=t count values(Web.src_ip) as src_ip values(Web.src_bunit) as src_bunit values(Web.src_port) as src_port
    values(Web.site) as names values(Web.status) as status values(Web.http_user_agent) as ua
  from datamodel=Web.Web
  where (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    NOT (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by Web.dest_ip Web.dest_port Web.dest_bunit fillnull_value="-"
| rename Web.* as *
| lookup dns_answer_ips.csv ip as dest_ip OUTPUT last as dns_seen
| where isnull(dns_seen)
| eval src_port=mvindex(src_port,0,19) | sort - count
```

### A5.6 C2: default framework paths, beaconing, 404 channels, POST channels

```spl
| tstats summariesonly=t count values(Web.http_method) as methods values(Web.status) as status values(Web.src_port) as src_port
    values(Web.http_user_agent) as ua min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    NOT (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
    (Web.uri_path="/ca" OR Web.uri_path="/dpixel" OR Web.uri_path="/__utm.gif" OR Web.uri_path="/pixel.gif" OR Web.uri_path="/g.pixel"
     OR Web.uri_path="/dot.gif" OR Web.uri_path="/updates.rss" OR Web.uri_path="/fwlink" OR Web.uri_path="/cm" OR Web.uri_path="/cx"
     OR Web.uri_path="/ptj" OR Web.uri_path="/match" OR Web.uri_path="/visit.js" OR Web.uri_path="/load" OR Web.uri_path="/push"
     OR Web.uri_path="/j.ad" OR Web.uri_path="/ga.js" OR Web.uri_path="/en_US/all.js" OR Web.uri_path="/activity"
     OR Web.uri_path="/IE9CompatViewList.xml" OR Web.uri_path="/submit.php" OR Web.uri_path="/admin/get.php" OR Web.uri_path="/news.php"
     OR Web.uri_path="/login/process.php" OR Web.uri_path="/en-us/index.html" OR Web.uri_path="/en-us/docs.html" OR Web.uri_path="/en-us/test.html")
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path
| rename Web.* as *
| eventstats dc(src_ip) as site_clients by site
| where site_clients<=3 AND count>=10
| eval src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort - count
```
Steady-interval callbacks, with the status mix:
```spl
| tstats summariesonly=t count values(Web.status) as status values(Web.http_method) as methods
  from datamodel=Web.Web
  where (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    NOT (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by _time span=1m Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.site
| rename Web.* as *
| eventstats dc(src_ip) as site_clients by site
| where site_clients<=3
| sort 0 src_ip site _time
| streamstats current=f last(_time) as prev by src_ip site
| eval gap=_time-prev
| stats count as active_minutes avg(gap) as avg_gap stdev(gap) as sd_gap values(status) as status values(methods) as methods
        values(src_bunit) as src_bunit values(dest_ip) as dest_ip values(dest_port) as dest_port by src_ip site
| where active_minutes>=60 AND sd_gap<avg_gap*0.2
| eval avg_gap_min=round(avg_gap/60,1), jitter_pct=round(sd_gap*100/avg_gap)
| eval note=case(mvcount(status)=1 AND status="404","only 404 answers: commands hidden in an error page",
                 isnotnull(mvfind(methods,"POST")),"POST in every cycle: results going out", true(),"-")
| sort - active_minutes
```
Low `jitter_pct` for hours to a site only one or two hosts use = scheduled callback. A
site that answers **only 404** to a client that keeps coming back is a known C2 trick.

### A5.7 DNS over HTTP seen in clear

```spl
| tstats summariesonly=t count dc(Web.uri_query) as distinct_queries values(Web.src_port) as src_port values(Web.status) as status
    values(Web.http_user_agent) as ua
  from datamodel=Web.Web
  where (Web.uri_path="*/dns-query*" OR Web.uri_query="dns=*" OR Web.uri_query="*&dns=*"
     OR Web.http_content_type="*dns-message*" OR Web.http_content_type="*dns-json*")
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.http_method
| rename Web.* as *
| eval src_port=mvindex(src_port,0,19) | sort - distinct_queries
```

## A6. IOC extraction from attack payloads

```spl
| inputlookup web_attack_hits.csv
| eval d=urldecode(urldecode(replace(uri_path." ".uri_query." ".form_data." ".http_user_agent,"\+"," ")))
| rex field=d max_match=20 "(?i)(?<ioc_url>(?:https?|ftp|ldaps?|rmi|dns|iiop|nis|corba|gopher)://[^\s'\"<>}|;,]+)"
| rex field=d max_match=20 "(?<ioc_ip>\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b)"
| rex field=d max_match=10 "(?i)(?:wget|curl|tftp|fetch|iwr|invoke-webrequest|downloadstring|downloadfile)\s+(?:-\S+\s+)*(?<ioc_download>[^\s'\"|;]+)"
| eval ioc=mvdedup(mvappend(ioc_url, ioc_ip, ioc_download))
| mvexpand ioc
| rex field=ioc "^(?:[a-z]+://)?(?<ioc_host>[^/:\s]+)(?::(?<ioc_port>\d+))?"
| eval type=case(match(ioc,"^[\d.]+$"),"ip", match(ioc,"://"),"url", true(),"download_arg")
| where NOT match(ioc_host,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)") AND ioc_host!=dest_ip AND ioc_host!=site
| stats count values(src_ip) as attacker_ip values(attack) as attack values(result) as result values(dest_ip) as target_ip
        values(dest_port) as target_port values(ioc_port) as ioc_port min(first) as first max(last) as last by type ioc ioc_host
| outputlookup web_iocs.csv
| convert ctime(first) ctime(last) | sort - count
```
`ioc_host` is the attacker's own server (LDAP host for log4shell, payload host for `wget`).
H2 checks every model for an internal host that contacted it.

---

# Part B - Network_Resolution.DNS

Fields: `DNS.src DNS.src_bunit DNS.src_port DNS.dest DNS.query DNS.name DNS.hostname
DNS.host_type DNS.host_addr DNS.bytes_in DNS.bytes_out`. The queries read `host_type` as
the record type, `host_addr` as answer addresses, `hostname` as answer host names (CNAME /
SRV / PTR targets): confirm with the check query at the top.

### B1. Operating systems, devices, security and remote-access tools per host

```spl
| tstats summariesonly=t count min(_time) as first max(_time) as last values(DNS.src_port) as src_port values(DNS.dest) as dest
  from datamodel=Network_Resolution.DNS
  where (DNS.query="*.pool.ntp.org" OR DNS.query="*.ubuntu.com" OR DNS.query="*.debian.org" OR DNS.query="*.centos.org" OR DNS.query="*.redhat.com"
     OR DNS.query="*.rockylinux.org" OR DNS.query="*.almalinux.org" OR DNS.query="*.fedoraproject.org" OR DNS.query="*.alpinelinux.org"
     OR DNS.query="*.opensuse.org" OR DNS.query="*.archlinux.org" OR DNS.query="*.freebsd.org" OR DNS.query="*.openwrt.org"
     OR DNS.query="api.snapcraft.io" OR DNS.query="*.proxmox.com" OR DNS.query="*.vmware.com" OR DNS.query="*.windowsupdate.com"
     OR DNS.query="*.msftconnecttest.com" OR DNS.query="*.msftncsi.com" OR DNS.query="time.windows.com" OR DNS.query="captive.apple.com"
     OR DNS.query="mesu.apple.com" OR DNS.query="connectivitycheck.gstatic.com" OR DNS.query="connectivitycheck.android.com"
     OR DNS.query="*.mikrotik.com" OR DNS.query="*.fortiguard.net" OR DNS.query="*.fortinet.net" OR DNS.query="*.paloaltonetworks.com"
     OR DNS.query="*.hik-connect.com" OR DNS.query="*.hikvision.com" OR DNS.query="*.ezvizlife.com" OR DNS.query="*.easy4ip.com"
     OR DNS.query="*.tplinkcloud.com" OR DNS.query="*.ubnt.com" OR DNS.query="*.ui.com" OR DNS.query="*.meraki.com"
     OR DNS.query="*.synology.com" OR DNS.query="*.quickconnect.to" OR DNS.query="*.qnap.com" OR DNS.query="*.myqnapcloud.com"
     OR DNS.query="*.kaspersky.com" OR DNS.query="*.eset.com" OR DNS.query="*.sophos.com" OR DNS.query="*.crowdstrike.com"
     OR DNS.query="*.sentinelone.net" OR DNS.query="*.trendmicro.com" OR DNS.query="*.bitdefender.net" OR DNS.query="*.symantec.com"
     OR DNS.query="*.teamviewer.com" OR DNS.query="*.anydesk.com" OR DNS.query="*.screenconnect.com" OR DNS.query="*.splashtop.com"
     OR DNS.query="*.rustdesk.com" OR DNS.query="*.logmein.com" OR DNS.query="*.atera.com" OR DNS.query="*.teleport.sh" OR DNS.query="*.tailscale.com"
     OR DNS.query="*.zerotier.com")
  by DNS.src DNS.src_bunit DNS.query fillnull_value="-"
| rename DNS.* as *
| eval q=lower(query)
| rex field=q "^\d\.(?<ntp_vendor>[a-z0-9-]+)\.pool\.ntp\.org$"
| eval tech=case(
    isnotnull(ntp_vendor),"OS (ntp pool): ".ntp_vendor,
    match(q,"ubuntu\.com$|snapcraft\.io$"),"OS: Ubuntu", match(q,"debian\.org$"),"OS: Debian", match(q,"centos\.org$"),"OS: CentOS",
    match(q,"redhat\.com$"),"OS: RHEL", match(q,"(rockylinux|almalinux)\.org$"),"OS: Rocky / Alma", match(q,"fedoraproject\.org$"),"OS: Fedora / EPEL",
    match(q,"alpinelinux\.org$"),"OS: Alpine (musl, often containers)", match(q,"opensuse\.org$"),"OS: openSUSE", match(q,"archlinux\.org$"),"OS: Arch",
    match(q,"freebsd\.org$"),"OS: FreeBSD", match(q,"openwrt\.org$"),"OS: OpenWrt (router, musl)",
    match(q,"proxmox\.com$"),"Hypervisor: Proxmox", match(q,"vmware\.com$"),"Hypervisor: VMware",
    match(q,"windowsupdate\.com$|msftconnecttest\.com$|msftncsi\.com$|time\.windows\.com$"),"OS: Windows",
    match(q,"apple\.com$"),"OS: Apple", match(q,"connectivitycheck\.(gstatic|android)\.com$"),"OS: Android / ChromeOS",
    match(q,"mikrotik\.com$"),"Network: MikroTik RouterOS", match(q,"forti(guard|net)\.net$"),"Network: Fortinet",
    match(q,"paloaltonetworks\.com$"),"Network: Palo Alto", match(q,"(ubnt|ui)\.com$"),"Network: Ubiquiti", match(q,"meraki\.com$"),"Network: Meraki",
    match(q,"tplinkcloud\.com$"),"Network: TP-Link", match(q,"(hik-connect|hikvision|ezvizlife)\.com$"),"Camera: Hikvision",
    match(q,"easy4ip\.com$"),"Camera: Dahua", match(q,"synology\.com$|quickconnect\.to$"),"NAS: Synology", match(q,"qnap\.com$|myqnapcloud\.com$"),"NAS: QNAP",
    match(q,"kaspersky|eset\.com$|sophos\.com$|crowdstrike\.com$|sentinelone\.net$|trendmicro\.com$|bitdefender\.net$|symantec\.com$"),"Security agent: ".replace(q,"^.*?([a-z0-9-]+)\.[a-z]+$","\1"),
    match(q,"teamviewer|anydesk|screenconnect|splashtop|rustdesk|logmein|atera|teleport\.sh|tailscale|zerotier"),"REMOTE ACCESS / OVERLAY: ".replace(q,"^.*?([a-z0-9-]+)\.[a-z]+$","\1"))
| where isnotnull(tech)
| stats sum(count) as queries min(first) as first max(last) as last values(src_port) as src_port values(dest) as dest by src src_bunit tech
| eval src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort src tech
```
Per-IP OS and device inventory with no agent. `REMOTE ACCESS / OVERLAY` on servers, or on
hosts where IT did not install it, deserves a question the same day.

### B2. Server software and development stack (update and package domains)

```spl
| tstats summariesonly=t count min(_time) as first max(_time) as last values(DNS.src_port) as src_port values(DNS.dest) as dest
  from datamodel=Network_Resolution.DNS
  where (DNS.query="api.wordpress.org" OR DNS.query="downloads.wordpress.org" OR DNS.query="updates.drupal.org" OR DNS.query="update.joomla.org"
     OR DNS.query="updates.jenkins.io" OR DNS.query="get.jenkins.io" OR DNS.query="version.gitlab.com" OR DNS.query="packages.gitlab.com"
     OR DNS.query="stats.grafana.org" OR DNS.query="*.grafana.com" OR DNS.query="*.elastic.co" OR DNS.query="*.hashicorp.com"
     OR DNS.query="registry.terraform.io" OR DNS.query="*.flareapp.io" OR DNS.query="flareapp.io" OR DNS.query="*.packagist.org" OR DNS.query="packagist.org"
     OR DNS.query="getcomposer.org" OR DNS.query="pecl.php.net" OR DNS.query="*.launchpadcontent.net" OR DNS.query="*.sentry.io"
     OR DNS.query="*.newrelic.com" OR DNS.query="*.nr-data.net" OR DNS.query="*.datadoghq.com" OR DNS.query="quickdraw.splunk.com"
     OR DNS.query="nginx.org" OR DNS.query="*.nginx.com" OR DNS.query="*.apache.org" OR DNS.query="repo.zabbix.com" OR DNS.query="repo.mysql.com"
     OR DNS.query="*.mariadb.org" OR DNS.query="repo.percona.com" OR DNS.query="*.postgresql.org" OR DNS.query="repo.mongodb.org"
     OR DNS.query="*.mongodb.net" OR DNS.query="packages.redis.io" OR DNS.query="*.docker.com" OR DNS.query="*.docker.io" OR DNS.query="*.k8s.io"
     OR DNS.query="ghcr.io" OR DNS.query="quay.io" OR DNS.query="get.helm.sh" OR DNS.query="*.nodesource.com" OR DNS.query="nodejs.org"
     OR DNS.query="packages.microsoft.com" OR DNS.query="*.letsencrypt.org" OR DNS.query="registry.npmjs.org" OR DNS.query="pypi.org"
     OR DNS.query="files.pythonhosted.org" OR DNS.query="rubygems.org" OR DNS.query="*.maven.org" OR DNS.query="repo.maven.apache.org"
     OR DNS.query="*.gradle.org" OR DNS.query="api.nuget.org" OR DNS.query="crates.io" OR DNS.query="*.crates.io" OR DNS.query="proxy.golang.org"
     OR DNS.query="sum.golang.org" OR DNS.query="*.visualstudio.com" OR DNS.query="plugins.jetbrains.com")
  by DNS.src DNS.src_bunit DNS.query fillnull_value="-"
| rename DNS.* as *
| eval q=lower(query)
| eval tech=case(
    match(q,"wordpress\.org$"),"CMS: WordPress", match(q,"drupal\.org$"),"CMS: Drupal", match(q,"joomla\.org$"),"CMS: Joomla",
    match(q,"flareapp\.io$"),"Framework: Laravel (Flare / Ignition)", match(q,"packagist\.org$|getcomposer\.org$"),"PHP: Composer",
    match(q,"pecl\.php\.net$"),"PHP: PECL extensions", match(q,"launchpadcontent\.net$"),"Ubuntu PPA (often PHP / nginx builds)",
    match(q,"nginx\.(org|com)$"),"Web server: nginx repository", match(q,"apache\.org$"),"Apache project download (httpd, Tomcat, Kafka, Maven)",
    match(q,"jenkins\.io$"),"CI: Jenkins", match(q,"gitlab\.com$"),"GitLab server / runner", match(q,"grafana\.(org|com)$"),"Monitoring: Grafana",
    match(q,"elastic\.co$"),"Elastic stack", match(q,"hashicorp\.com$|terraform\.io$"),"HashiCorp (Terraform / Vault / Consul)",
    match(q,"sentry\.io$"),"App error reporting: Sentry", match(q,"newrelic\.com$|nr-data\.net$"),"APM: New Relic", match(q,"datadoghq\.com$"),"APM: Datadog",
    match(q,"splunk\.com$"),"Splunk", match(q,"zabbix\.com$"),"Monitoring: Zabbix", match(q,"mysql\.com$|mariadb\.org$|percona\.com$"),"Database: MySQL / MariaDB",
    match(q,"postgresql\.org$"),"Database: PostgreSQL", match(q,"mongodb\.(org|net)$"),"Database: MongoDB", match(q,"redis\.io$"),"Database: Redis",
    match(q,"docker\.(com|io)$|ghcr\.io$|quay\.io$"),"Containers: Docker / registries", match(q,"k8s\.io$|helm\.sh$"),"Containers: Kubernetes",
    match(q,"nodesource\.com$|nodejs\.org$|npmjs\.org$"),"Runtime: Node.js", match(q,"pypi\.org$|pythonhosted\.org$"),"Runtime: Python",
    match(q,"rubygems\.org$"),"Runtime: Ruby", match(q,"maven\.org$|maven\.apache\.org$|gradle\.org$"),"Runtime: Java build",
    match(q,"nuget\.org$|packages\.microsoft\.com$"),"Runtime: .NET", match(q,"crates\.io$"),"Runtime: Rust", match(q,"golang\.org$"),"Runtime: Go",
    match(q,"letsencrypt\.org$"),"TLS: ACME / certbot", match(q,"visualstudio\.com$|jetbrains\.com$"),"Developer IDE")
| where isnotnull(tech)
| stats sum(count) as queries min(first) as first max(last) as last values(query) as names values(src_port) as src_port by src src_bunit tech
| eval src_port=mvindex(src_port,0,19), names=mvindex(names,0,4)
| convert ctime(first) ctime(last) | sort src tech
```
A server that asks for `api.wordpress.org` runs WordPress; `flareapp.io` + `packagist.org`
= a Laravel app. This finds software that is HTTPS-only and invisible in the Web model.

### B3. Internal services by name (with their IPs)

```spl
| tstats summariesonly=t count values(DNS.src) as src values(DNS.src_bunit) as src_bunit values(DNS.host_addr) as host_addr
  from datamodel=Network_Resolution.DNS
  where (DNS.query="gitlab*" OR DNS.query="git.*" OR DNS.query="jenkins*" OR DNS.query="grafana*" OR DNS.query="kibana*" OR DNS.query="elastic*"
     OR DNS.query="prometheus*" OR DNS.query="zabbix*" OR DNS.query="vault*" OR DNS.query="consul*" OR DNS.query="nexus*" OR DNS.query="harbor*"
     OR DNS.query="registry*" OR DNS.query="sonar*" OR DNS.query="jira*" OR DNS.query="confluence*" OR DNS.query="wiki*" OR DNS.query="minio*"
     OR DNS.query="k8s*" OR DNS.query="kube*" OR DNS.query="rancher*" OR DNS.query="argocd*" OR DNS.query="portainer*" OR DNS.query="phpmyadmin*"
     OR DNS.query="pma.*" OR DNS.query="adminer*" OR DNS.query="pgadmin*" OR DNS.query="mysql*" OR DNS.query="postgres*" OR DNS.query="mongo*"
     OR DNS.query="redis*" OR DNS.query="rabbit*" OR DNS.query="kafka*" OR DNS.query="tomcat*" OR DNS.query="mail.*" OR DNS.query="webmail*"
     OR DNS.query="owa.*" OR DNS.query="exchange*" OR DNS.query="vpn*" OR DNS.query="cpanel*" OR DNS.query="admin*" OR DNS.query="panel*"
     OR DNS.query="staging*" OR DNS.query="stage.*" OR DNS.query="dev.*" OR DNS.query="test.*" OR DNS.query="uat.*" OR DNS.query="api.*"
     OR DNS.query="sso.*" OR DNS.query="keycloak*" OR DNS.query="ldap*" OR DNS.query="matrix*" OR DNS.query="element*" OR DNS.query="splunk*"
     OR DNS.query="backup*" OR DNS.query="veeam*" OR DNS.query="vcenter*" OR DNS.query="esxi*" OR DNS.query="proxmox*")
  by DNS.query
| rename DNS.* as *
| eval server_ip=mvfilter(match(host_addr,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"))
| where isnotnull(server_ip)
| rex field=query "^(?<label>[a-z0-9]+)"
| eval n_src=mvcount(src), src=mvindex(src,0,49)
| table label query server_ip n_src src src_bunit count | sort label
```

### B4. Service-discovery names

```spl
| tstats summariesonly=t count values(DNS.src) as src values(DNS.src_bunit) as src_bunit values(DNS.hostname) as targets
  from datamodel=Network_Resolution.DNS
  where (DNS.query="_*" OR DNS.query="autodiscover.*" OR DNS.query="lyncdiscover.*" OR DNS.query="wpad*" OR DNS.query="isatap*"
     OR DNS.query="*.svc.cluster.local" OR DNS.query="*.consul" OR DNS.query="*.docker.internal")
  by DNS.query
| rename DNS.* as *
| eval q=lower(query)
| eval service=case(
    match(q,"^_ldap\._tcp\.(dc|gc|pdc)\._msdcs|^_kerberos\.|^_gc\._tcp|^_kpasswd"),"Active Directory",
    match(q,"^_vlmcs\._tcp"),"Windows KMS activation", match(q,"^(_autodiscover\._tcp|autodiscover\.)"),"Exchange / Microsoft 365 autodiscover",
    match(q,"^(_sip|_sipfederationtls|lyncdiscover)"),"SIP / Skype for Business", match(q,"^_matrix(-fed)?\._tcp"),"Matrix federation",
    match(q,"^_xmpp-(client|server)\._tcp"),"XMPP", match(q,"^_mongodb\._tcp"),"MongoDB (SRV connection string)",
    match(q,"^_etcd-(server|client)"),"etcd", match(q,"^_(imaps?|submission|pop3s?|caldavs?|carddavs?)\._tcp"),"mail client setup",
    match(q,"^_acme-challenge\."),"ACME DNS validation", match(q,"^_dmarc\.|\._domainkey\."),"DMARC / DKIM",
    match(q,"^_(http|https|ipp|ipps|printer|airplay|googlecast|smb|ssh|workstation)\._tcp"),"service browsing (printers, casting, shares)",
    match(q,"^wpad"),"WPAD proxy auto-discovery (hijack risk)", match(q,"^isatap"),"ISATAP",
    match(q,"svc\.cluster\.local$"),"Kubernetes service names", match(q,"\.consul$"),"Consul service names",
    match(q,"docker\.internal$"),"Docker Desktop", true(),"other underscore name")
| stats sum(count) as queries values(src) as src values(src_bunit) as src_bunit values(query) as names values(targets) as targets by service
| eval src=mvindex(src,0,49), names=mvindex(names,0,5), targets=mvindex(targets,0,9) | sort - queries
```
`targets` (SRV answers) names the real servers: domain controllers, the Matrix server.

### B5. Where names are hosted (CNAME targets) and dangling CNAMEs

```spl
| tstats summariesonly=t count values(DNS.src) as src values(DNS.src_bunit) as src_bunit values(DNS.host_addr) as host_addr
  from datamodel=Network_Resolution.DNS where DNS.hostname=*
  by DNS.query DNS.hostname
| rename DNS.* as *
| eval t=lower(hostname)
| eval provider=case(
    match(t,"cloudfront\.net$"),"AWS CloudFront", match(t,"s3[.-].*amazonaws\.com$"),"AWS S3", match(t,"elb\.amazonaws\.com$|elasticbeanstalk\.com$"),"AWS ELB / Beanstalk",
    match(t,"azurewebsites\.net$|cloudapp\.(net|azure\.com)$|trafficmanager\.net$|azureedge\.net$|blob\.core\.windows\.net$"),"Azure",
    match(t,"googlehosted\.com$|appspot\.com$|web\.app$|firebaseapp\.com$|run\.app$"),"Google Cloud / Firebase",
    match(t,"cdn\.cloudflare\.net$|pages\.dev$|workers\.dev$"),"Cloudflare", match(t,"fastly\.net$"),"Fastly",
    match(t,"akamai(edge)?\.net$|edgekey\.net$|edgesuite\.net$"),"Akamai", match(t,"arvancdn\.(ir|com)$|arvancloud"),"ArvanCloud",
    match(t,"incapdns\.net$"),"Imperva", match(t,"github\.io$"),"GitHub Pages", match(t,"gitlab\.io$"),"GitLab Pages",
    match(t,"herokuapp\.com$|herokudns\.com$"),"Heroku", match(t,"netlify\.(app|com)$"),"Netlify", match(t,"vercel(-dns)?\.(app|com)$"),"Vercel",
    match(t,"wpengine\.com$|kinsta\.cloud$|wordpress\.com$"),"managed WordPress", match(t,"myshopify\.com$"),"Shopify",
    match(t,"zendesk\.com$|freshdesk\.com$|statuspage\.io$|readme\.io$|hubspot\.net$"),"SaaS help desk / status page",
    match(t,"outlook\.com$|office\.com$"),"Microsoft 365", true(),null())
| where isnotnull(provider)
| eval dangling=if(isnull(host_addr),"NO ADDRESS RETURNED","-"), src=mvindex(src,0,19)
| table provider query hostname dangling host_addr src src_bunit count | sort provider query
```
Add `DNS.query="*.yourdomain.tld"` to `where` for your own names. A name of yours pointing
to a third-party platform with **no address** is a subdomain-takeover candidate.

### B6. Rebinding, sinkholed names, resolver bypass, DoH bootstrap

```spl
| tstats summariesonly=t count values(DNS.src) as src values(DNS.src_bunit) as src_bunit values(DNS.src_port) as src_port
    values(DNS.dest) as dest min(_time) as first max(_time) as last
  from datamodel=Network_Resolution.DNS
  where (DNS.host_addr=10.0.0.0/8 OR DNS.host_addr=172.16.0.0/12 OR DNS.host_addr=192.168.0.0/16
     OR DNS.host_addr=127.0.0.0/8 OR DNS.host_addr=169.254.0.0/16 OR DNS.host_addr="0.0.0.0")
  by DNS.query DNS.host_addr
| rename DNS.* as *
| search NOT query IN ("*.yourdomain.tld","*.local","*.lan","*.internal","*.in-addr.arpa","localhost*")
| eval kind=case(host_addr="0.0.0.0" OR match(host_addr,"^127\."),"sinkholed / blocked name (a host keeps asking)",
    match(host_addr,"^169\.254\."),"answer points to link-local / metadata",
    true(),"public name answers with a private address (rebinding, or vendor record)")
| eval src=mvindex(src,0,49), src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort kind - count
```
```spl
| tstats summariesonly=t count dc(DNS.query) as names values(DNS.src_port) as src_port min(_time) as first max(_time) as last
  from datamodel=Network_Resolution.DNS
  where (DNS.src=10.0.0.0/8 OR DNS.src=172.16.0.0/12 OR DNS.src=192.168.0.0/16)
    (NOT (DNS.dest=10.0.0.0/8 OR DNS.dest=172.16.0.0/12 OR DNS.dest=192.168.0.0/16)
     OR DNS.query="dns.google" OR DNS.query="*cloudflare-dns.com" OR DNS.query="dns.quad9.net" OR DNS.query="doh.opendns.com"
     OR DNS.query="*.nextdns.io" OR DNS.query="dns.adguard-dns.com" OR DNS.query="dns.mullvad.net" OR DNS.query="doh.dns.sb"
     OR DNS.query="use-application-dns.net")
  by DNS.src DNS.src_bunit DNS.dest
| rename DNS.* as *
| eval kind=if(match(dest,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"),"asked for an encrypted-DNS provider name","talks to an outside resolver directly")
| eval src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort kind - count
```
Exclude your own resolvers and forwarders from the second query.

### B7. Reverse-lookup sweeps, fixed source port, open resolver, fast flux, look-alikes

```spl
| tstats summariesonly=t count dc(DNS.query) as ptr_names values(DNS.src_port) as src_port values(DNS.dest) as dest
  from datamodel=Network_Resolution.DNS where DNS.query="*.in-addr.arpa"
  by _time span=10m DNS.src DNS.src_bunit
| rename DNS.* as *
| where ptr_names>=100
| stats max(ptr_names) as max_ptr_10m sum(count) as queries min(_time) as first max(_time) as last values(dest) as dest by src src_bunit
| convert ctime(first) ctime(last) | sort - max_ptr_10m
```
```spl
| tstats summariesonly=t count dc(DNS.src_port) as distinct_ports min(DNS.src_port) as min_port max(DNS.src_port) as max_port
    values(DNS.src_port) as src_port dc(DNS.query) as names values(DNS.dest) as dest
  from datamodel=Network_Resolution.DNS by DNS.src DNS.src_bunit
| rename DNS.* as *
| where count>=500
| eval why=case(distinct_ports<=5,"almost fixed source port (weak resolver, or a tunnel client)", max_port<1024,"privileged source ports only",
                max_port-min_port<1000,"narrow source port range")
| where isnotnull(why)
| eval src_port=mvindex(src_port,0,19) | sort - count
```
```spl
| tstats summariesonly=t count dc(DNS.query) as names sum(DNS.bytes_in) as bytes_in sum(DNS.bytes_out) as bytes_out values(DNS.src_port) as src_port
  from datamodel=Network_Resolution.DNS
  where NOT (DNS.src=10.0.0.0/8 OR DNS.src=172.16.0.0/12 OR DNS.src=192.168.0.0/16)
    (DNS.dest=10.0.0.0/8 OR DNS.dest=172.16.0.0/12 OR DNS.dest=192.168.0.0/16)
  by DNS.src DNS.dest
| rename DNS.* as *
| eval ratio=round(max(bytes_in,bytes_out)/(min(bytes_in,bytes_out)+1),1), src_port=mvindex(src_port,0,19) | sort - count
```
Outside clients asking your DNS servers for names that are not yours = an open resolver;
a high `ratio` on a few repeated names = it is used to amplify an attack on `src`.
```spl
| tstats summariesonly=t count dc(DNS.host_addr) as addresses values(DNS.src) as src values(DNS.src_bunit) as src_bunit
  from datamodel=Network_Resolution.DNS
  where DNS.host_addr=* OR DNS.query="*yourbrand*"
  by DNS.query
| rename DNS.* as *
| eval kind=case(match(lower(query),"yourbrand") AND NOT match(lower(query),"(^|\.)yourdomain\.tld$"),"look-alike of your brand",
                 addresses>=15 AND mvcount(src)<=5,"many addresses, few clients (fast flux)")
| where isnotnull(kind)
| search NOT query IN ("*.akamai*","*.cloudfront.net","*.amazonaws.com","*.googlevideo.com","*.pool.ntp.org","*.fbcdn.net")
| eval src=mvindex(src,0,49) | sort kind - addresses
```

### B8. Host headers that nobody resolved (domain fronting, hard-coded hosts)

```spl
| tstats summariesonly=t count as web_requests values(Web.src_ip) as src_ip values(Web.src_bunit) as src_bunit values(Web.src_port) as src_port
    values(Web.dest_ip) as dest_ip values(Web.dest_port) as dest_port values(Web.dest_bunit) as dest_bunit values(Web.status) as status
  from datamodel=Web.Web
  where (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    NOT (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by Web.site
| eval name=lower(replace('Web.site',":\d+$",""))
| where mvcount(src_ip)<=3 AND NOT match(name,"^[\d.]+$")
| join type=left name
    [| tstats summariesonly=t count as dns_queries from datamodel=Network_Resolution.DNS
        where [| tstats summariesonly=t dc(Web.src_ip) as c from datamodel=Web.Web
                 where (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
                   NOT (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
                 by Web.site
               | where c<=3 | eval "DNS.query"=lower(replace('Web.site',":\d+$","")) | fields "DNS.query" | head 5000]
        by DNS.query
     | eval name=lower('DNS.query') | fields name dns_queries]
| where isnull(dns_queries)
| eval src_port=mvindex(src_port,0,19)
| table name web_requests src_ip src_bunit src_port dest_ip dest_port dest_bunit status | sort - web_requests
```
Run both sides over the same range, at least 24 hours.

---

# Part C - Flow.Suricata

Fields: `Suricata.src Suricata.src_ip Suricata.src_port Suricata.src_bunit Suricata.dest
Suricata.dest_ip Suricata.dest_port Suricata.dest_bunit Suricata.app Suricata.protocol
Suricata.tcp_state Suricata.bytes_in Suricata.bytes_out Suricata.packets_in
Suricata.packets_out Suricata.bunit`.

```spl
| tstats summariesonly=t count sum(Suricata.bytes_in) as bytes_in sum(Suricata.bytes_out) as bytes_out
    from datamodel=Flow.Suricata by Suricata.protocol Suricata.app Suricata.tcp_state fillnull_value="-"
| sort - count
```
Two things to learn from this check:

* **`tcp_state` values.** Suricata writes `new`, `syn_sent`, `syn_recv`, `established`,
  `fin1`, `fin2`, `closed`... A flow that never left `syn_sent` or `new` got no answer.
* **Byte direction.** The queries assume `bytes_out` = sent by `src`, `bytes_in` = received
  by `src`. Test with one known upload; if it is the other way round, swap the two names.

`app` is what Suricata recognised from the traffic itself, whatever the port. That makes
this model the best place to find a protocol hiding on the wrong port.

### C1. Service inventory (which server offers what, and to whom)

```spl
| tstats summariesonly=t count values(Suricata.src_ip) as src_ip values(Suricata.src_bunit) as src_bunit
    sum(Suricata.bytes_in) as bytes_in sum(Suricata.bytes_out) as bytes_out min(_time) as first max(_time) as last
  from datamodel=Flow.Suricata
  where (Suricata.dest_ip=10.0.0.0/8 OR Suricata.dest_ip=172.16.0.0/12 OR Suricata.dest_ip=192.168.0.0/16)
    (Suricata.tcp_state=established OR Suricata.tcp_state=closed OR Suricata.tcp_state=fin* OR Suricata.protocol=udp OR Suricata.protocol=UDP)
  by Suricata.dest_ip Suricata.dest_port Suricata.dest_bunit Suricata.protocol Suricata.app fillnull_value="-"
| rename Suricata.* as *
| eval a=lower(app)
| eval tech=case(
    dest_port=8009,"Tomcat AJP connector", dest_port=9000,"PHP-FPM FastCGI / SonarQube / Portainer",
    dest_port=3306,"MySQL / MariaDB", dest_port=5432,"PostgreSQL", dest_port=1433,"SQL Server", dest_port=1521,"Oracle DB",
    dest_port=27017,"MongoDB", dest_port=6379,"Redis", dest_port=11211,"memcached", dest_port=9200 OR dest_port=9300,"Elasticsearch",
    dest_port=5601,"Kibana", dest_port=5672 OR dest_port=15672,"RabbitMQ", dest_port=9092,"Kafka", dest_port=2181,"ZooKeeper",
    dest_port=2375 OR dest_port=2376,"Docker API", dest_port=6443,"Kubernetes API", dest_port=10250,"kubelet", dest_port=2379,"etcd",
    dest_port=8500,"Consul", dest_port=8200,"Vault", dest_port=9090,"Prometheus", dest_port=3000,"Grafana / Node dev server",
    dest_port=8161 OR dest_port=61616,"ActiveMQ", dest_port=7001,"WebLogic", dest_port=8983,"Solr", dest_port=873,"rsync",
    dest_port=5900,"VNC", dest_port=5985 OR dest_port=5986,"WinRM", dest_port=10000,"Webmin", dest_port=8089,"Splunk management",
    dest_port=8291,"MikroTik Winbox", dest_port=23,"Telnet", dest_port=161,"SNMP", dest_port=389 OR dest_port=636,"LDAP",
    dest_port=88,"Kerberos", dest_port=445,"SMB", dest_port=3389,"RDP", dest_port=22,"SSH", dest_port=21,"FTP", dest_port=25 OR dest_port=587,"SMTP",
    true(),if(a!="-" AND a!="failed",a,"unknown"))
| eval port_note=case(
    a="ssh" AND dest_port!=22,"SSH on a non-standard port", a="http" AND NOT in(dest_port,80,8080,8000,8008,8081,8888),"HTTP on an unusual port",
    a="tls" AND NOT in(dest_port,443,8443,993,995,465,636,853,5986),"TLS on an unusual port",
    a="rdp" AND dest_port!=3389,"RDP on a non-standard port", a="smb" AND dest_port!=445,"SMB on a non-standard port",
    a="ftp" AND dest_port!=21,"FTP on a non-standard port", true(),"-")
| eval reached_from=if(mvcount(mvfilter(NOT match(src_ip,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")))>0,"EXTERNAL","internal only")
| eval other_units=mvfilter(src_bunit!=dest_bunit), n_src=mvcount(src_ip), src_ip=mvindex(src_ip,0,49)
| convert ctime(first) ctime(last) | sort reached_from tech dest_ip
```
Only answered flows are counted, so every row is a real listening service. AJP (8009),
PHP-FPM (9000), Redis, memcached, Docker API and etcd should be reachable only from the
application server next to them: `EXTERNAL` or `other_units` filled is a finding.

### C2. Protocol on the wrong port (tunnels and covert channels)

```spl
| tstats summariesonly=t count sum(Suricata.bytes_out) as bytes_out sum(Suricata.bytes_in) as bytes_in
    values(Suricata.src_port) as src_port min(_time) as first max(_time) as last
  from datamodel=Flow.Suricata
  where (Suricata.src_ip=10.0.0.0/8 OR Suricata.src_ip=172.16.0.0/12 OR Suricata.src_ip=192.168.0.0/16)
    NOT (Suricata.dest_ip=10.0.0.0/8 OR Suricata.dest_ip=172.16.0.0/12 OR Suricata.dest_ip=192.168.0.0/16)
    (Suricata.dest_port=53 OR Suricata.dest_port=80 OR Suricata.dest_port=443 OR Suricata.dest_port=123 OR Suricata.dest_port=22
     OR Suricata.dest_port=25 OR Suricata.dest_port=853 OR Suricata.app=ssh OR Suricata.app=rdp OR Suricata.app=smb OR Suricata.app=ftp)
  by Suricata.src_ip Suricata.src_bunit Suricata.dest_ip Suricata.dest_port Suricata.dest_bunit Suricata.protocol Suricata.app fillnull_value="-"
| rename Suricata.* as *
| eval a=lower(app), pr=lower(protocol)
| eval mismatch=case(
    dest_port=53 AND a!="dns","port 53 without DNS inside (tunnel or VPN on the DNS port)",
    dest_port=443 AND pr="tcp" AND NOT in(a,"tls","http","http2","-") ,"TCP 443 that is not TLS",
    dest_port=443 AND pr="tcp" AND a="http","plain HTTP on 443",
    dest_port=80 AND NOT in(a,"http","-"),"port 80 without HTTP inside",
    dest_port=123 AND a!="ntp" AND bytes_out>100000,"port 123 with large data (not NTP)",
    dest_port=22 AND a!="ssh","port 22 without SSH inside",
    dest_port=25 AND a!="smtp","port 25 without SMTP inside",
    a="ssh" AND dest_port!=22,"SSH to a non-standard outside port (reverse tunnel?)",
    in(a,"rdp","smb","ftp"),"file or desktop protocol to the internet")
| where isnotnull(mismatch)
| eval MB_out=round(bytes_out/1048576,2), MB_in=round(bytes_in/1048576,2), src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort - MB_out
```
`app=-` (not recognised yet) is left out on purpose; add `a="failed"` rows if your check
query shows that value for flows Suricata could not identify. This complements your DNS
and ICMP tunnel work: DNSTT on TCP/443, WireGuard on UDP/53 and SSH on 443 all land here.

### C3. Port scans and sweeps (connections nobody answered)

```spl
| tstats summariesonly=t count dc(Suricata.dest_ip) as targets dc(Suricata.dest_port) as ports
    values(Suricata.dest_port) as dest_port values(Suricata.dest_bunit) as dest_bunit values(Suricata.src_port) as src_port
  from datamodel=Flow.Suricata
  where (Suricata.tcp_state=syn_sent OR Suricata.tcp_state=new)
  by _time span=10m Suricata.src_ip Suricata.src_bunit
| rename Suricata.* as *
| where targets>=50 OR ports>=50
| eval kind=case(targets>=50 AND ports<=5,"sweep: few ports across many hosts", ports>=50 AND targets<=5,"port scan of a few hosts", true(),"wide scan")
| eval zone=if(match(src_ip,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"),"INTERNAL","external")
| eval dest_port=mvindex(dest_port,0,29), src_port=mvindex(src_port,0,19)
| sort zone - targets
```
What the scanner found (the ports that did answer):
```spl
| tstats summariesonly=t count values(Suricata.app) as app from datamodel=Flow.Suricata
  where Suricata.src_ip="<scanner IP>" (Suricata.tcp_state=established OR Suricata.tcp_state=closed OR Suricata.tcp_state=fin*)
  by Suricata.dest_ip Suricata.dest_port Suricata.dest_bunit
```
An `INTERNAL` sweep on 445, 3389, 22 or 5985 is the first move of worms and ransomware.

### C4. Lateral movement (one host opens admin protocols on many others)

```spl
| tstats summariesonly=t count values(Suricata.dest_ip) as dest_ip values(Suricata.dest_bunit) as dest_bunit
    values(Suricata.src_port) as src_port sum(Suricata.bytes_out) as bytes_out min(_time) as first max(_time) as last
  from datamodel=Flow.Suricata
  where (Suricata.src_ip=10.0.0.0/8 OR Suricata.src_ip=172.16.0.0/12 OR Suricata.src_ip=192.168.0.0/16)
    (Suricata.dest_ip=10.0.0.0/8 OR Suricata.dest_ip=172.16.0.0/12 OR Suricata.dest_ip=192.168.0.0/16)
    (Suricata.dest_port=445 OR Suricata.dest_port=3389 OR Suricata.dest_port=22 OR Suricata.dest_port=5985 OR Suricata.dest_port=5986
     OR Suricata.dest_port=135 OR Suricata.dest_port=139 OR Suricata.dest_port=23 OR Suricata.dest_port=5900 OR Suricata.dest_port=1433
     OR Suricata.dest_port=3306 OR Suricata.dest_port=8291)
    (Suricata.tcp_state=established OR Suricata.tcp_state=closed OR Suricata.tcp_state=fin*)
  by Suricata.src_ip Suricata.src_bunit Suricata.dest_port Suricata.app fillnull_value="-"
| rename Suricata.* as *
| eval targets=mvcount(dest_ip), units=mvcount(dest_bunit)
| where targets>=10
| eval src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort - targets
```
Expected: admin jump hosts, monitoring, backup and patch servers. A user workstation with
answered SMB or RDP sessions to ten machines in several units is not.

### C5. Data leaving (large or one-sided outbound flows)

```spl
| tstats summariesonly=t count sum(Suricata.bytes_out) as bytes_out sum(Suricata.bytes_in) as bytes_in
    values(Suricata.src_port) as src_port values(Suricata.app) as app min(_time) as first max(_time) as last
  from datamodel=Flow.Suricata
  where (Suricata.src_ip=10.0.0.0/8 OR Suricata.src_ip=172.16.0.0/12 OR Suricata.src_ip=192.168.0.0/16)
    NOT (Suricata.dest_ip=10.0.0.0/8 OR Suricata.dest_ip=172.16.0.0/12 OR Suricata.dest_ip=192.168.0.0/16)
  by Suricata.src_ip Suricata.src_bunit Suricata.dest_ip Suricata.dest_port Suricata.dest_bunit Suricata.protocol
| rename Suricata.* as *
| eval MB_out=round(bytes_out/1048576,1), MB_in=round(bytes_in/1048576,1), ratio=round(bytes_out/(bytes_in+1),1)
| where MB_out>=100 OR (MB_out>=10 AND ratio>=10)
| eventstats dc(src_ip) as hosts_using_dest by dest_ip
| eval src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort - MB_out
```
`ratio` = sent / received. Browsing is download-heavy (ratio below 1); backups, uploads
and exfiltration are the opposite. `hosts_using_dest=1` on a big upload is the row to open.

### C6. Remote-access, VPN, anonymity, mining and callback ports

```spl
| tstats summariesonly=t count sum(Suricata.bytes_out) as bytes_out sum(Suricata.bytes_in) as bytes_in
    values(Suricata.src_port) as src_port values(Suricata.app) as app values(Suricata.tcp_state) as tcp_state
    min(_time) as first max(_time) as last
  from datamodel=Flow.Suricata
  where (Suricata.src_ip=10.0.0.0/8 OR Suricata.src_ip=172.16.0.0/12 OR Suricata.src_ip=192.168.0.0/16)
    NOT (Suricata.dest_ip=10.0.0.0/8 OR Suricata.dest_ip=172.16.0.0/12 OR Suricata.dest_ip=192.168.0.0/16)
    (Suricata.dest_port=21115 OR Suricata.dest_port=21116 OR Suricata.dest_port=21117 OR Suricata.dest_port=21118 OR Suricata.dest_port=21119
     OR Suricata.dest_port=5938 OR Suricata.dest_port=7070 OR Suricata.dest_port=6568 OR Suricata.dest_port=5900 OR Suricata.dest_port=3389
     OR Suricata.dest_port=22 OR Suricata.dest_port=23 OR Suricata.dest_port=445 OR Suricata.dest_port=51820 OR Suricata.dest_port=1194
     OR Suricata.dest_port=500 OR Suricata.dest_port=4500 OR Suricata.dest_port=1701 OR Suricata.dest_port=1723 OR Suricata.dest_port=1080
     OR Suricata.dest_port=9001 OR Suricata.dest_port=9030 OR Suricata.dest_port=9050 OR Suricata.dest_port=9150 OR Suricata.dest_port=853
     OR Suricata.dest_port=3333 OR Suricata.dest_port=4444 OR Suricata.dest_port=5555 OR Suricata.dest_port=7777 OR Suricata.dest_port=14444
     OR Suricata.dest_port=14433 OR Suricata.dest_port=45700 OR Suricata.dest_port=6667 OR Suricata.dest_port=6697 OR Suricata.dest_port=25
     OR Suricata.dest_port=389 OR Suricata.dest_port=636 OR Suricata.dest_port=1099 OR Suricata.dest_port=1389 OR Suricata.dest_port=8291)
  by Suricata.src_ip Suricata.src_bunit Suricata.dest_ip Suricata.dest_port Suricata.dest_bunit Suricata.protocol
| rename Suricata.* as *
| eval what=case(
    dest_port>=21115 AND dest_port<=21119,"RustDesk", dest_port=5938,"TeamViewer", dest_port=7070 OR dest_port=6568,"AnyDesk",
    dest_port=5900,"VNC to the internet", dest_port=3389,"RDP to the internet", dest_port=22,"SSH to the internet", dest_port=23,"Telnet to the internet",
    dest_port=445,"SMB to the internet (data or password-hash leak)", dest_port=51820,"WireGuard", dest_port=1194,"OpenVPN",
    dest_port=500 OR dest_port=4500 OR dest_port=1701 OR dest_port=1723,"IPsec / L2TP / PPTP VPN", dest_port=1080,"SOCKS proxy",
    dest_port=9001 OR dest_port=9030 OR dest_port=9050 OR dest_port=9150,"Tor", dest_port=853,"DNS over TLS (bypasses your DNS logs)",
    in(dest_port,3333,5555,7777,14444,14433,45700),"mining pool port", dest_port=4444,"Metasploit default / mining",
    dest_port=6667 OR dest_port=6697,"IRC", dest_port=25,"direct SMTP (only mail servers should do this)",
    in(dest_port,389,636,1099,1389),"LDAP / RMI to the internet (JNDI exploit callback)", dest_port=8291,"MikroTik Winbox to the internet")
| eval answered=if(isnotnull(mvfind(tcp_state,"established|closed|fin")) OR bytes_in>0,"yes","no")
| eval MB_out=round(bytes_out/1048576,2), MB_in=round(bytes_in/1048576,2), src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort what - count
```
`LDAP / RMI to the internet` from a Java server is the callback of a Log4Shell or JNDI
exploit that worked. `direct SMTP` from a workstation is a spam bot or a stealer mailing
out. For RustDesk, `MB_in` on 21117 means a real remote session, not only registration.

### C7. Servers that start connections to the internet

```spl
| tstats summariesonly=t count values(Suricata.dest_ip) as dest_ip values(Suricata.dest_port) as dest_port values(Suricata.app) as app
    values(Suricata.src_port) as src_port sum(Suricata.bytes_out) as bytes_out min(_time) as first max(_time) as last
  from datamodel=Flow.Suricata
  where NOT (Suricata.dest_ip=10.0.0.0/8 OR Suricata.dest_ip=172.16.0.0/12 OR Suricata.dest_ip=192.168.0.0/16)
    [| tstats summariesonly=t count from datamodel=Flow.Suricata
         where NOT (Suricata.src_ip=10.0.0.0/8 OR Suricata.src_ip=172.16.0.0/12 OR Suricata.src_ip=192.168.0.0/16)
           (Suricata.dest_ip=10.0.0.0/8 OR Suricata.dest_ip=172.16.0.0/12 OR Suricata.dest_ip=192.168.0.0/16)
           (Suricata.tcp_state=established OR Suricata.tcp_state=closed)
         by Suricata.dest_ip
     | rename Suricata.dest_ip as Suricata.src_ip | fields Suricata.src_ip]
  by Suricata.src_ip Suricata.src_bunit
| rename Suricata.* as *
| eval MB_out=round(bytes_out/1048576,1), n_dest=mvcount(dest_ip), dest_ip=mvindex(dest_ip,0,49), src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort - n_dest
```
The inner search finds hosts that outsiders connect to (your public servers); the outer
one lists what those servers themselves connect to. Normal: updates, DNS, NTP, partner
APIs. New destinations after an alert from A2.1 are the callback.

### C8. New listening services (run daily)

```spl
| tstats summariesonly=t min(_time) as first_seen max(_time) as last_seen values(Suricata.src_ip) as src_ip
    values(Suricata.src_bunit) as src_bunit values(Suricata.app) as app
  from datamodel=Flow.Suricata
  where earliest=-1d@d latest=@d (Suricata.dest_ip=10.0.0.0/8 OR Suricata.dest_ip=172.16.0.0/12 OR Suricata.dest_ip=192.168.0.0/16)
    Suricata.dest_port<32768 (Suricata.tcp_state=established OR Suricata.tcp_state=closed)
  by Suricata.dest_ip Suricata.dest_port Suricata.dest_bunit Suricata.protocol
| rename Suricata.* as *
| eval src_ip=mvindex(src_ip,0,19)
| inputlookup append=t flow_listeners.csv
| stats min(first_seen) as first_seen max(last_seen) as last_seen values(src_ip) as src_ip values(src_bunit) as src_bunit values(app) as app
        by dest_ip dest_port dest_bunit protocol
| outputlookup flow_listeners.csv
| where first_seen>=relative_time(now(),"-1d@d")
| convert ctime(first_seen) ctime(last_seen)
```
A new answered port on a workstation (bind shell, SOCKS proxy, a tunnel endpoint, an
ad-hoc web server) appears here the day it opens. Seed once over 30 days.

### C9. Beaconing by flow (works for HTTPS and any protocol)

```spl
| tstats summariesonly=t count sum(Suricata.bytes_out) as bytes_out
  from datamodel=Flow.Suricata
  where (Suricata.src_ip=10.0.0.0/8 OR Suricata.src_ip=172.16.0.0/12 OR Suricata.src_ip=192.168.0.0/16)
    NOT (Suricata.dest_ip=10.0.0.0/8 OR Suricata.dest_ip=172.16.0.0/12 OR Suricata.dest_ip=192.168.0.0/16)
  by _time span=1m Suricata.src_ip Suricata.src_bunit Suricata.dest_ip Suricata.dest_port
| rename Suricata.* as *
| eventstats dc(src_ip) as dest_clients by dest_ip
| where dest_clients<=3
| sort 0 src_ip dest_ip dest_port _time
| streamstats current=f last(_time) as prev by src_ip dest_ip dest_port
| eval gap=_time-prev
| stats count as active_minutes avg(gap) as avg_gap stdev(gap) as sd_gap avg(bytes_out) as avg_bytes stdev(bytes_out) as sd_bytes
        values(src_bunit) as src_bunit by src_ip dest_ip dest_port
| where active_minutes>=60 AND sd_gap<avg_gap*0.2
| eval avg_gap_min=round(avg_gap/60,1), jitter_pct=round(sd_gap*100/avg_gap), same_size=if(sd_bytes<avg_bytes*0.1,"yes","no")
| sort - active_minutes
```
Same interval **and** same size every time (`same_size=yes`) is a program checking in,
not a person.

### C10. SSH: servers, brute force, large transfers

```spl
| tstats summariesonly=t count values(Suricata.src_ip) as src_ip values(Suricata.src_bunit) as src_bunit
    sum(Suricata.bytes_in) as bytes_in sum(Suricata.bytes_out) as bytes_out avg(Suricata.bytes_out) as avg_out
    min(_time) as first max(_time) as last
  from datamodel=Flow.Suricata
  where Suricata.app=ssh OR Suricata.dest_port=22
  by Suricata.dest_ip Suricata.dest_port Suricata.dest_bunit
| rename Suricata.* as *
| eval n_src=mvcount(src_ip), MB_total=round((bytes_in+bytes_out)/1048576,1)
| eval note=mvappend(
    if(dest_port!=22,"SSH on a non-standard port",null()),
    if(count>=200 AND avg_out<5000,"many short sessions (password guessing)",null()),
    if(MB_total>=500,"large transfer over SSH (scp, rsync, or a tunnel)",null()),
    if(mvcount(mvfilter(NOT match(src_ip,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")))>0 AND match(dest_ip,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"),"reachable from the internet",null()))
| eval src_ip=mvindex(src_ip,0,49)
| convert ctime(first) ctime(last) | sort - count
```
Every SSH server in the network with who connects to it. Combine with H3 (banners) to tell
Dropbear routers from OpenSSH servers.

### C11. ICMP and UDP volume (cross-check for your tunnel hunts)

```spl
| tstats summariesonly=t count sum(Suricata.bytes_out) as bytes_out sum(Suricata.bytes_in) as bytes_in
    sum(Suricata.packets_out) as packets_out values(Suricata.src_port) as src_port min(_time) as first max(_time) as last
  from datamodel=Flow.Suricata
  where (Suricata.protocol=icmp OR Suricata.protocol=ICMP OR Suricata.protocol=1 OR Suricata.dest_port=53 OR Suricata.dest_port=123 OR Suricata.dest_port=67)
  by Suricata.src_ip Suricata.src_bunit Suricata.dest_ip Suricata.dest_port Suricata.dest_bunit Suricata.protocol fillnull_value="-"
| rename Suricata.* as *
| eval bytes_per_packet=round(bytes_out/(packets_out+1)), MB=round((bytes_out+bytes_in)/1048576,1)
| where MB>=20 OR (lower(protocol)="icmp" AND bytes_per_packet>=200)
| eval src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort - MB
```
Megabytes of ICMP, or tens of megabytes to one outside address on 53 / 123 / 67, is a
tunnel; normal ping is about 80 to 100 bytes per packet.

---

# Part D - Intrusion_Detection.IDS_Attacks

Fields from you: `action dvc dvc_bunit bunit bunit_ip src src_ip dest http.hostname
http.status`. I also use the standard `signature`, `category` and `severity`. `dest_port`
was not in your list, so it is not used; add `IDS_Attacks.dest_port` to the `by` clauses if
your model has it.

```spl
| tstats summariesonly=t count from datamodel=Intrusion_Detection.IDS_Attacks
    by IDS_Attacks.category IDS_Attacks.action IDS_Attacks.severity fillnull_value="-" | sort - count
```

### D1. Exploit alerts where the web server answered with success

```spl
| tstats summariesonly=t count values(IDS_Attacks.src_ip) as src_ip values(IDS_Attacks.action) as action
    values(IDS_Attacks.dvc) as dvc min(_time) as first max(_time) as last
  from datamodel=Intrusion_Detection.IDS_Attacks
  where IDS_Attacks.http.status=2*
    (IDS_Attacks.signature="*EXPLOIT*" OR IDS_Attacks.signature="*WEB_SPECIFIC*" OR IDS_Attacks.signature="*WEB_SERVER*" OR IDS_Attacks.signature="*ATTACK*"
     OR IDS_Attacks.signature="*RCE*" OR IDS_Attacks.signature="*Injection*" OR IDS_Attacks.signature="*Traversal*" OR IDS_Attacks.signature="*CVE*"
     OR IDS_Attacks.signature="*webshell*" OR IDS_Attacks.signature="*Backdoor*" OR IDS_Attacks.category="*Web Application Attack*"
     OR IDS_Attacks.category="*Attempted Administrator*" OR IDS_Attacks.category="*Attempted User*")
  by IDS_Attacks.dest IDS_Attacks.bunit IDS_Attacks.http.hostname IDS_Attacks.http.status IDS_Attacks.signature fillnull_value="-"
| rename IDS_Attacks.http.hostname as http_hostname, IDS_Attacks.http.status as http_status, IDS_Attacks.* as *
| rex field=signature "(?i)(?<cve>CVE[-_]\d{4}[-_]\d{4,7})"
| eval blocked=if(isnotnull(mvfind(action,"(?i)block|drop|reject")),"blocked","NOT BLOCKED")
| eval n_src=mvcount(src_ip), src_ip=mvindex(src_ip,0,49)
| convert ctime(first) ctime(last) | sort - blocked - count
```
An exploit signature together with HTTP 200 and `NOT BLOCKED` is the shortest list of
"this may have worked" in the whole SIEM. Confirm with A2.3 and H2 for the same `dest`.

### D2. Internal hosts that trigger alerts (infected or misused machines)

```spl
| tstats summariesonly=t count values(IDS_Attacks.dest) as dest values(IDS_Attacks.signature) as signature
    values(IDS_Attacks.action) as action min(_time) as first max(_time) as last
  from datamodel=Intrusion_Detection.IDS_Attacks
  where (IDS_Attacks.src_ip=10.0.0.0/8 OR IDS_Attacks.src_ip=172.16.0.0/12 OR IDS_Attacks.src_ip=192.168.0.0/16)
  by IDS_Attacks.src_ip IDS_Attacks.bunit IDS_Attacks.category fillnull_value="-"
| rename IDS_Attacks.* as *
| eval all=lower(mvjoin(signature," | "))
| eval meaning=case(
    match(all,"malware|trojan|cnc|c2|botnet|ransom|stealer|backdoor|beacon|cobalt|meterpreter"),"1 - malware / command-and-control traffic",
    match(all,"coinminer|miner|stratum"),"1 - coin miner",
    match(all,"exploit|attack|injection|rce|shellcode"),"2 - this host attacks others",
    match(all,"scan|sweep|nmap|masscan|brute"),"2 - this host scans or guesses passwords",
    match(all,"tor |vpn|proxy|tunnel|anydesk|teamviewer|rustdesk|ngrok|dns over|doh"),"3 - tunnel / remote access / anonymiser",
    match(all,"dyndns|dynamic dns|\.tk|\.top|\.xyz|suspicious|hunting"),"3 - suspicious destination",
    true(),"4 - policy / informational")
| eval outside_targets=mvcount(mvfilter(NOT match(dest,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")))
| eval n_dest=mvcount(dest), dest=mvindex(dest,0,49), signature=mvindex(signature,0,9)
| convert ctime(first) ctime(last) | sort meaning - count
```

### D3. Victim, then attacker (the same host on both sides of alerts)

```spl
| tstats summariesonly=t count as times_attacked min(_time) as first_attacked values(IDS_Attacks.signature) as attacked_with
    values(IDS_Attacks.src_ip) as attacked_by
  from datamodel=Intrusion_Detection.IDS_Attacks
  where (IDS_Attacks.dest=10.0.0.0/8 OR IDS_Attacks.dest=172.16.0.0/12 OR IDS_Attacks.dest=192.168.0.0/16)
    (IDS_Attacks.signature="*EXPLOIT*" OR IDS_Attacks.signature="*ATTACK*" OR IDS_Attacks.signature="*CVE*" OR IDS_Attacks.signature="*WEB_*")
  by IDS_Attacks.dest
| rename IDS_Attacks.dest as ip
| join type=inner ip
    [| tstats summariesonly=t count as times_alerting_as_source min(_time) as first_as_source values(IDS_Attacks.signature) as then_did
         values(IDS_Attacks.dest) as then_contacted
       from datamodel=Intrusion_Detection.IDS_Attacks
       where (IDS_Attacks.src_ip=10.0.0.0/8 OR IDS_Attacks.src_ip=172.16.0.0/12 OR IDS_Attacks.src_ip=192.168.0.0/16)
         (IDS_Attacks.signature="*MALWARE*" OR IDS_Attacks.signature="*TROJAN*" OR IDS_Attacks.signature="*CnC*" OR IDS_Attacks.signature="*SCAN*"
          OR IDS_Attacks.signature="*EXPLOIT*" OR IDS_Attacks.signature="*Miner*" OR IDS_Attacks.signature="*Shell*")
       by IDS_Attacks.src_ip
     | rename IDS_Attacks.src_ip as ip]
| where first_as_source>=first_attacked
| eval hours_between=round((first_as_source-first_attacked)/3600,1)
| eval attacked_with=mvindex(attacked_with,0,4), attacked_by=mvindex(attacked_by,0,19), then_did=mvindex(then_did,0,4), then_contacted=mvindex(then_contacted,0,19)
| convert ctime(first_attacked) ctime(first_as_source) | sort hours_between
```
A server that received exploit alerts and later began producing malware, scan or shell
alerts itself was taken over between the two times.

### D4. Which host names and technologies are being attacked

```spl
| tstats summariesonly=t count values(IDS_Attacks.src_ip) as src_ip values(IDS_Attacks.signature) as signature
    values(IDS_Attacks.http.status) as http_status values(IDS_Attacks.action) as action
  from datamodel=Intrusion_Detection.IDS_Attacks
  where IDS_Attacks.http.hostname=*
  by IDS_Attacks.dest IDS_Attacks.bunit IDS_Attacks.http.hostname
| rename IDS_Attacks.http.hostname as http_hostname, IDS_Attacks.* as *
| eval all=lower(mvjoin(signature," | "))
| eval tech_targeted=mvappend(
    if(match(all,"tomcat"),"Tomcat",null()), if(match(all,"apache"),"Apache",null()), if(match(all,"nginx"),"nginx",null()),
    if(match(all,"laravel"),"Laravel",null()), if(match(all,"thinkphp"),"ThinkPHP",null()), if(match(all,"\bphp"),"PHP",null()),
    if(match(all,"wordpress"),"WordPress",null()), if(match(all,"drupal"),"Drupal",null()), if(match(all,"joomla"),"Joomla",null()),
    if(match(all,"struts"),"Struts",null()), if(match(all,"spring"),"Spring",null()), if(match(all,"log4j"),"Log4j",null()),
    if(match(all,"\biis\b"),"IIS",null()), if(match(all,"exchange"),"Exchange",null()), if(match(all,"jenkins"),"Jenkins",null()),
    if(match(all,"confluence"),"Confluence",null()), if(match(all,"weblogic"),"WebLogic",null()), if(match(all,"fortinet|fortigate|citrix|pulse|ivanti|f5"),"VPN / edge device",null()))
| eval got_200=if(isnotnull(mvfind(http_status,"^2")),"YES","no"), n_src=mvcount(src_ip), src_ip=mvindex(src_ip,0,49), signature=mvindex(signature,0,5)
| table dest bunit http_hostname tech_targeted got_200 http_status action n_src src_ip count signature | sort - got_200 - count
```
Compare `tech_targeted` with what the server really runs (A1.3, G1). Attacks for a
technology it has, with `got_200=YES`, are the ones to read.

### D5. Detected but not blocked; and noisy signatures to tune

```spl
| tstats summariesonly=t count values(IDS_Attacks.src_ip) as src_ip values(IDS_Attacks.dest) as dest values(IDS_Attacks.dvc) as dvc
  from datamodel=Intrusion_Detection.IDS_Attacks
  by IDS_Attacks.signature IDS_Attacks.category IDS_Attacks.severity IDS_Attacks.action fillnull_value="-"
| rename IDS_Attacks.* as *
| eval n_src=mvcount(src_ip), n_dest=mvcount(dest)
| eval note=case(
    NOT match(action,"(?i)block|drop|reject") AND match(lower(signature." ".category),"exploit|trojan|malware|cnc|web application attack|attempted admin"),"serious and only detected - consider blocking",
    count>=10000 AND n_src<=3 AND n_dest<=3,"very noisy between a few hosts - tune or fix the source",
    count>=10000,"very noisy - review", true(),"-")
| where note!="-"
| eval src_ip=mvindex(src_ip,0,19), dest=mvindex(dest,0,19) | sort - count
```

### D6. Signatures never seen before (run daily)

```spl
| tstats summariesonly=t min(_time) as first_seen max(_time) as last_seen count values(IDS_Attacks.src_ip) as src_ip
    values(IDS_Attacks.dest) as dest values(IDS_Attacks.category) as category
  from datamodel=Intrusion_Detection.IDS_Attacks where earliest=-1d@d latest=@d
  by IDS_Attacks.signature
| rename IDS_Attacks.signature as signature
| eval src_ip=mvindex(src_ip,0,19), dest=mvindex(dest,0,19)
| inputlookup append=t ids_signatures_seen.csv
| stats min(first_seen) as first_seen max(last_seen) as last_seen sum(count) as count values(src_ip) as src_ip values(dest) as dest
        values(category) as category by signature
| outputlookup ids_signatures_seen.csv
| where first_seen>=relative_time(now(),"-1d@d")
| convert ctime(first_seen) ctime(last_seen) | sort - count
```

### D7. Sensor coverage (which sensors and units are silent)

```spl
| tstats summariesonly=t count max(_time) as last_alert dc(IDS_Attacks.signature) as signatures
  from datamodel=Intrusion_Detection.IDS_Attacks
  by IDS_Attacks.dvc IDS_Attacks.dvc_bunit fillnull_value="-"
| rename IDS_Attacks.* as *
| eval hours_silent=round((now()-last_alert)/3600,1)
| convert ctime(last_alert) | sort - hours_silent
```
A sensor that normally produces thousands of alerts and has been silent for hours is
down, or its traffic mirror is broken; a unit with almost no alerts is probably not covered.

---

# Part E - Email.Email

Fields from you: `src dest` (and their bunit / ip / port fields) `url user action
status_code method protocol message_info_id xref recipient_status file_name file_size
server_response size`. There is no sender, recipient or subject field in that list, so
these queries work from the **conversation between mail client and mail server**. If your
model also has `src_user`, `recipient` or `subject`, tell me and I will add the content hunts.

Run this first; several queries depend on what these fields really contain:
```spl
| tstats summariesonly=t count from datamodel=Email.Email
    by Email.protocol Email.method Email.status_code Email.action Email.recipient_status fillnull_value="-"
| sort - count
```
Assumed below: `status_code` = the server reply code (250 accepted, 235 login OK, 535
login failed, 550 / 554 rejected, 4xx try later), `method` = the mail command or login
method, `user` = the account that logged in or sent.

### E1. Mail servers and their software (from the server answer)

```spl
| tstats summariesonly=t count values(Email.src) as src values(Email.src_bunit) as src_bunit values(Email.status_code) as status_code
    min(_time) as first max(_time) as last
  from datamodel=Email.Email where Email.server_response=*
  by Email.dest Email.dest_port Email.dest_bunit Email.protocol Email.server_response fillnull_value="-"
| rename Email.* as *
| eval r=lower(server_response)
| eval software=case(
    match(r,"postfix"),"Postfix", match(r,"exim"),"Exim", match(r,"sendmail"),"Sendmail",
    match(r,"microsoft esmtp|exchange"),"Microsoft Exchange", match(r,"zimbra"),"Zimbra", match(r,"dovecot"),"Dovecot",
    match(r,"courier"),"Courier", match(r,"cyrus"),"Cyrus", match(r,"hmailserver"),"hMailServer", match(r,"mdaemon"),"MDaemon",
    match(r,"kerio"),"Kerio", match(r,"axigen"),"Axigen", match(r,"haraka"),"Haraka", match(r,"opensmtpd"),"OpenSMTPD",
    match(r,"qmail"),"qmail", match(r,"mailenable"),"MailEnable", match(r,"icewarp"),"IceWarp",
    match(r,"proofpoint|barracuda|mimecast|ironport|fortimail|sophos|symantec|trend"),"mail security gateway",
    match(r,"google|gsmtp"),"Google", match(r,"outlook\.com|protection\.outlook"),"Microsoft 365", true(),null())
| rex field=server_response "(?<version>\d+\.\d+(?:\.\d+)*)"
| where isnotnull(software)
| eval zone=if(match(dest,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"),"internal","external")
| stats sum(count) as messages values(software) as software values(version) as version values(src) as src values(src_bunit) as src_bunit
        min(first) as first max(last) as last by zone dest dest_port dest_bunit protocol
| eval n_src=mvcount(src), src=mvindex(src,0,49)
| convert ctime(first) ctime(last) | sort zone dest
```
The greeting and reply text name the mail software and often its version. An internal row
you do not recognise is a mail server nobody manages.

### E2. Mail login guessing and spraying, with success

```spl
| tstats summariesonly=t count values(Email.src_port) as src_port
  from datamodel=Email.Email
  where (Email.status_code=535 OR Email.status_code=534 OR Email.status_code=530 OR Email.status_code=235
     OR Email.action=failure OR Email.action=failed OR Email.action=success)
  by _time span=10m Email.src Email.src_bunit Email.dest Email.dest_port Email.dest_bunit Email.protocol Email.user Email.status_code fillnull_value="-"
| rename Email.* as *
| eval failed=if(match(status_code,"^53[045]$"),count,0), ok=if(status_code="235",count,0)
| stats sum(failed) as failed sum(ok) as succeeded dc(user) as users values(user) as sample_users
        values(eval(if(status_code="235",user,null()))) as users_logged_in values(src_port) as src_port
        by _time src src_bunit dest dest_port dest_bunit protocol
| where failed>=10 OR users>=10
| eval pattern=if(users>=10,"spraying (many accounts)","brute force (few accounts)")
| eval broke_in=if(succeeded>0,"YES","no"), sample_users=mvindex(sample_users,0,9), src_port=mvindex(src_port,0,19)
| sort - broke_in - failed
```
`users_logged_in` after a run of failures from the same address are compromised mailboxes.
If your logins appear with other codes, replace 535 / 235 with what the check query shows.

### E3. One account from many places; one place with many accounts

```spl
| tstats summariesonly=t count values(Email.src) as src values(Email.src_bunit) as src_bunit values(Email.protocol) as protocol
    min(_time) as first max(_time) as last
  from datamodel=Email.Email where Email.user=*
  by Email.user
| rename Email.* as *
| eval n_src=mvcount(src), outside=mvcount(mvfilter(NOT match(src,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")))
| where n_src>=5 OR outside>=3
| eval src=mvindex(src,0,49)
| convert ctime(first) ctime(last) | sort - outside - n_src
```
An account used from many outside addresses in a short time was shared, or stolen and
sold. The reverse view (`by Email.src`, `values(Email.user)`) finds shared scripts, NAT
gateways and attacker hosts holding many accounts.

### E4. Rejections: who is being refused and why

```spl
| tstats summariesonly=t count values(Email.user) as user values(Email.recipient_status) as recipient_status
    min(_time) as first max(_time) as last
  from datamodel=Email.Email
  where (Email.status_code=4* OR Email.status_code=5*)
  by Email.src Email.src_bunit Email.dest Email.dest_port Email.dest_bunit Email.status_code Email.server_response fillnull_value="-"
| rename Email.* as *
| eval r=lower(server_response)
| eval reason=case(
    match(r,"relay|not permitted to relay|relaying denied"),"relay attempt refused (someone tests you as an open relay)",
    match(r,"spamhaus|blacklist|blocklist|blocked|listed|barracuda|reputation|sorbs|spamcop"),"sender is on a blocklist",
    match(r,"spf|dkim|dmarc"),"SPF / DKIM / DMARC failure",
    match(r,"user unknown|no such user|does not exist|recipient rejected|mailbox unavailable|5\.1\.1"),"unknown recipient (address guessing, or old lists)",
    match(r,"spam|junk|content rejected|policy"),"refused as spam / by policy",
    match(r,"virus|malware|infected"),"refused: malware",
    match(r,"auth|535|5\.7\.8"),"authentication required or failed",
    match(r,"quota|full|552"),"mailbox full", match(r,"too many|rate|throttl|4\.7\."),"rate limited",
    match(r,"greylist|try again|temporar"),"temporary refusal / greylisting", match(r,"tls|starttls"),"TLS required",
    true(),"other")
| eval direction=if(match(src,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"),"your host was refused","you refused an outside sender")
| stats sum(count) as refusals values(status_code) as status_code values(user) as user values(server_response) as example
        min(first) as first max(last) as last by direction reason src src_bunit dest dest_port dest_bunit
| eval example=mvindex(example,0,1), user=mvindex(user,0,9)
| convert ctime(first) ctime(last) | sort direction - refusals
```
Three things to look for: your own server on a **blocklist** (something inside sends spam),
many **unknown recipient** answers to one outside sender (address harvesting), and
**relay** tests against your servers.

### E5. Hosts that send mail straight to the internet (not your mail servers)

```spl
| tstats summariesonly=t count values(Email.dest) as dest values(Email.dest_port) as dest_port values(Email.user) as user
    values(Email.status_code) as status_code sum(Email.size) as bytes min(_time) as first max(_time) as last
  from datamodel=Email.Email
  where (Email.src=10.0.0.0/8 OR Email.src=172.16.0.0/12 OR Email.src=192.168.0.0/16)
    NOT (Email.dest=10.0.0.0/8 OR Email.dest=172.16.0.0/12 OR Email.dest=192.168.0.0/16)
    (Email.protocol=smtp OR Email.protocol=SMTP OR Email.dest_port=25 OR Email.dest_port=587 OR Email.dest_port=465)
  by Email.src Email.src_bunit
| rename Email.* as *
| eval n_dest=mvcount(dest), MB=round(bytes/1048576,1), dest=mvindex(dest,0,49)
| convert ctime(first) ctime(last) | sort - n_dest
```
Exclude your mail servers and gateways. A workstation that delivers to dozens of outside
mail servers is a spam bot; one that sends to a single outside server may be a stealer
mailing its loot. Web servers here = contact forms, or an abused form / mailer script:
```spl
| tstats summariesonly=t count values(Email.dest) as dest values(Email.user) as user values(Email.status_code) as status_code
  from datamodel=Email.Email
  where [| tstats summariesonly=t count from datamodel=Web.Web
            where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
            by Web.dest_ip | rename Web.dest_ip as "Email.src" | fields "Email.src"]
  by Email.src Email.src_bunit
| rename Email.* as *
| eval n_dest=mvcount(dest), dest=mvindex(dest,0,49) | sort - count
```

### E6. Dangerous attachments

```spl
| tstats summariesonly=t count values(Email.user) as user values(Email.action) as action values(Email.status_code) as status_code
    max(Email.file_size) as file_size min(_time) as first max(_time) as last
  from datamodel=Email.Email
  where (Email.file_name="*.exe" OR Email.file_name="*.scr" OR Email.file_name="*.com" OR Email.file_name="*.pif" OR Email.file_name="*.js"
     OR Email.file_name="*.jse" OR Email.file_name="*.vbs" OR Email.file_name="*.vbe" OR Email.file_name="*.wsf" OR Email.file_name="*.hta"
     OR Email.file_name="*.lnk" OR Email.file_name="*.bat" OR Email.file_name="*.cmd" OR Email.file_name="*.ps1" OR Email.file_name="*.msi"
     OR Email.file_name="*.jar" OR Email.file_name="*.iso" OR Email.file_name="*.img" OR Email.file_name="*.vhd*" OR Email.file_name="*.one"
     OR Email.file_name="*.docm" OR Email.file_name="*.xlsm" OR Email.file_name="*.xlsb" OR Email.file_name="*.xll" OR Email.file_name="*.chm"
     OR Email.file_name="*.html" OR Email.file_name="*.htm" OR Email.file_name="*.svg" OR Email.file_name="*.zip" OR Email.file_name="*.rar"
     OR Email.file_name="*.7z" OR Email.file_name="*.ace" OR Email.file_name="*.cab")
  by Email.src Email.src_bunit Email.dest Email.dest_port Email.dest_bunit Email.file_name fillnull_value="-"
| rename Email.* as *
| eval f=lower(file_name)
| eval risk=case(
    match(f,"\.(pdf|docx?|xlsx?|jpe?g|png|txt)\.[a-z0-9]{2,4}$") OR match(f,"\s{5,}\."),"double or hidden extension",
    match(f,"\.(exe|scr|com|pif|msi|jar|bat|cmd|ps1)$"),"program", match(f,"\.(js|jse|vbs|vbe|wsf|hta|lnk|chm|xll)$"),"script / shortcut",
    match(f,"\.(iso|img|vhdx?)$"),"disk image", match(f,"\.(docm|xlsm|xlsb|one)$"),"macro / OneNote document",
    match(f,"\.(html?|svg)$"),"HTML / SVG (login page inside the attachment)", true(),"archive")
| eval delivered=if(isnotnull(mvfind(status_code,"^2")) AND NOT match(mvjoin(action," "),"(?i)block|quarantin|reject|drop"),"DELIVERED","stopped")
| eval user=mvindex(user,0,9)
| convert ctime(first) ctime(last) | sort risk - delivered
```
Same file from many senders (a campaign): `| stats values(src) as src dc(src) as senders by file_name file_size | where senders>=5`.

### E7. Links in mail and who opened them (join with Web and DNS)

```spl
| tstats summariesonly=t count values(Email.src) as src values(Email.dest) as dest values(Email.user) as user values(Email.action) as action
  from datamodel=Email.Email where Email.url=*
  by Email.url
| rename Email.* as *
| rex field=url "^(?:[a-z]+://)?(?<url_host>[^/:?#]+)"
| eval h=lower(url_host)
| eval why=mvappend(
    if(match(h,"^[\d.]+$"),"IP address link",null()),
    if(match(h,"^(bit\.ly|t\.co|tinyurl\.com|goo\.gl|is\.gd|cutt\.ly|rb\.gy|ow\.ly|rebrand\.ly|shorturl\.at|t\.ly)$"),"link shortener",null()),
    if(match(h,"ngrok|trycloudflare\.com|pages\.dev|workers\.dev|web\.app|firebaseapp\.com|glitch\.me|netlify\.app|vercel\.app|github\.io|weebly\.com|blogspot\.|sites\.google\.com|forms\.gle|typeform\.com|jotform\.com"),"free hosting / form service",null()),
    if(match(h,"\.(zip|mov|top|xyz|tk|ml|ga|cf|gq|icu|click|link|buzz|monster|sbs|cyou|rest)$"),"cheap or abused TLD",null()),
    if(match(h,"(^|\.)xn--"),"punycode name",null()),
    if(match(lower(url),"(login|signin|verify|secure|account|update|password|webmail|office365|microsoft|outlook).*\.(php|html?)"),"login-like page",null()),
    if(match(url,"@[^/]*/") OR match(url,"%40"),"user@host trick in the URL",null()))
| where isnotnull(why)
| eval src=mvindex(src,0,19), user=mvindex(user,0,9)
| table url_host why count src dest user action url | sort - count
```
```spl
| tstats summariesonly=t count values(Web.src_port) as src_port values(Web.http_method) as methods values(Web.status) as status
    values(Web.uri_path) as paths min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    [| tstats summariesonly=t count from datamodel=Email.Email where Email.url=* by Email.url
     | rex field=Email.url "^(?:[a-z]+://)?(?<h>[^/:?#]+)"
     | stats sum(count) as mails by h | where mails<=20
     | eval "Web.site"=h."*" | fields "Web.site" | head 3000]
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site
| rename Web.* as *
| eval posted_data=if(isnotnull(mvfind(methods,"POST")),"YES - something was submitted","no")
| eval src_port=mvindex(src_port,0,19), paths=mvindex(paths,0,4)
| convert ctime(first) ctime(last) | sort - posted_data first
```
`posted_data=YES` on a phishing host = the user typed something in: reset that account.
For HTTPS sites use the same subsearch against DNS (`"DNS.query"=h`, grouped
`by DNS.src DNS.src_bunit DNS.query`).

### E8. Large mail volume leaving

```spl
| tstats summariesonly=t count sum(Email.size) as bytes sum(Email.file_size) as attachment_bytes values(Email.file_name) as file_name
    values(Email.dest) as dest values(Email.src) as src
  from datamodel=Email.Email
  where (Email.src=10.0.0.0/8 OR Email.src=172.16.0.0/12 OR Email.src=192.168.0.0/16) Email.status_code=2*
  by _time span=1d Email.user Email.src_bunit fillnull_value="-"
| rename Email.* as *
| eventstats avg(bytes) as normal stdev(bytes) as sd by user
| eval MB=round(bytes/1048576,1), MB_attachments=round(attachment_bytes/1048576,1)
| where MB>=50 AND bytes>normal+3*sd
| eval file_name=mvindex(file_name,0,9), dest=mvindex(dest,0,19) | sort - MB
```
A day when one account sends far more than its own usual amount.

### E9. Mail protocols without encryption

```spl
| tstats summariesonly=t count values(Email.user) as user values(Email.src) as src values(Email.src_bunit) as src_bunit
  from datamodel=Email.Email
  where (Email.dest_port=110 OR Email.dest_port=143 OR Email.dest_port=25 OR Email.dest_port=587) Email.user=*
  by Email.dest Email.dest_port Email.dest_bunit Email.protocol Email.method fillnull_value="-"
| rename Email.* as *
| eval n_users=mvcount(user), user=mvindex(user,0,19), src=mvindex(src,0,49) | sort - n_users
```
Your sensor could read the account name, so the password travelled in clear text too
(POP3 110, IMAP 143, SMTP login without STARTTLS). Move those clients to 995 / 993 / 465.

### E10. System accounts reveal what runs where

```spl
| tstats summariesonly=t count values(Email.dest) as dest min(_time) as first max(_time) as last
  from datamodel=Email.Email
  where (Email.user="www-data*" OR Email.user="apache*" OR Email.user="nginx*" OR Email.user="tomcat*" OR Email.user="root*" OR Email.user="nobody*"
     OR Email.user="wordpress*" OR Email.user="jenkins*" OR Email.user="gitlab*" OR Email.user="zabbix*" OR Email.user="nagios*" OR Email.user="grafana*"
     OR Email.user="mysql*" OR Email.user="postgres*" OR Email.user="oracle*" OR Email.user="backup*" OR Email.user="splunk*" OR Email.user="noreply*"
     OR Email.user="alert*" OR Email.user="monitor*" OR Email.user="scanner*" OR Email.user="printer*" OR Email.user="ups*")
  by Email.src Email.src_bunit Email.user
| rename Email.* as *
| eval local=lower(replace(user,"@.*$",""))
| eval tech=case(local="www-data","Debian / Ubuntu web server (Apache, nginx or PHP-FPM user)", local="apache","RHEL-family Apache httpd",
    local="nginx","nginx", local="tomcat","Tomcat", match(local,"wordpress"),"WordPress", match(local,"jenkins"),"Jenkins",
    match(local,"gitlab"),"GitLab", match(local,"zabbix|nagios|grafana|monitor|alert"),"monitoring system",
    match(local,"mysql|postgres|oracle"),"database server", match(local,"backup"),"backup system",
    match(local,"scanner|printer|ups"),"office device", true(),"system account")
| convert ctime(first) ctime(last) | sort tech src
```

---

# Part F - Malware.Malware_Attacks (standard CIM names)

### F1. Infections that were not stopped; reinfection

```spl
| tstats summariesonly=t count latest(Malware_Attacks.action) as last_action values(Malware_Attacks.action) as actions
    values(Malware_Attacks.file_path) as file_path values(Malware_Attacks.user) as user min(_time) as first max(_time) as last
  from datamodel=Malware.Malware_Attacks
  by Malware_Attacks.dest Malware_Attacks.dest_bunit Malware_Attacks.signature fillnull_value="-"
| rename Malware_Attacks.* as *
| where NOT match(last_action,"(?i)block|delet|quarantin|clean|remov")
| eval file_path=mvindex(file_path,0,4)
| convert ctime(first) ctime(last) | sort - last
```
```spl
| tstats summariesonly=t count from datamodel=Malware.Malware_Attacks
  by _time span=1d Malware_Attacks.dest Malware_Attacks.dest_bunit Malware_Attacks.signature fillnull_value="-"
| rename Malware_Attacks.* as *
| stats dc(_time) as days sum(count) as detections min(_time) as first max(_time) as last by dest dest_bunit signature
| where days>=3
| convert ctime(first) ctime(last) | sort - days
```
The antivirus removes the file and something puts it back: persistence is still there.

### F2. Outbreaks and new signatures

```spl
| tstats summariesonly=t values(Malware_Attacks.dest) as dest values(Malware_Attacks.dest_bunit) as dest_bunit count
  from datamodel=Malware.Malware_Attacks by _time span=1h Malware_Attacks.signature
| rename Malware_Attacks.* as *
| eval hosts=mvcount(dest) | where hosts>=5 | sort - hosts
```
```spl
| tstats summariesonly=t min(_time) as first_seen max(_time) as last_seen values(Malware_Attacks.dest) as dest
    values(Malware_Attacks.dest_bunit) as dest_bunit
  from datamodel=Malware.Malware_Attacks where earliest=-1d@d latest=@d
  by Malware_Attacks.signature
| rename Malware_Attacks.signature as signature
| inputlookup append=t malware_signatures_seen.csv
| stats min(first_seen) as first_seen max(last_seen) as last_seen values(dest) as dest values(dest_bunit) as dest_bunit by signature
| outputlookup malware_signatures_seen.csv
| where first_seen>=relative_time(now(),"-1d@d")
| convert ctime(first_seen) ctime(last_seen)
```

### F3. What kind of malware, and how it arrived

```spl
| tstats summariesonly=t count values(Malware_Attacks.dest) as dest values(Malware_Attacks.dest_bunit) as dest_bunit
    values(Malware_Attacks.action) as action
  from datamodel=Malware.Malware_Attacks
  by Malware_Attacks.signature Malware_Attacks.file_path fillnull_value="-"
| rename Malware_Attacks.* as *
| eval s=lower(signature), fp=lower(file_path)
| eval family=case(
    match(s,"ransom|lockbit|conti|ryuk|wannacry|blackcat|akira"),"ransomware",
    match(s,"mimikatz|cobalt|beacon|meterpreter|metasploit|bloodhound|sharphound|rubeus|impacket|psexec|lazagne|hacktool|sliver|havoc"),"attacker tooling",
    match(s,"webshell|web shell|backdoor[.:/]?(php|jsp|asp)|c99|r57|chopper|behinder|godzilla|antsword|b374k"),"webshell",
    match(s,"miner|xmrig|coin"),"coin miner", match(s,"stealer|redline|vidar|raccoon|lumma|formbook|agenttesla|keylog|spy"),"information stealer",
    match(s,"exploit|cve[-_]\d{4}"),"exploit", match(s,"downloader|dropper|loader|emotet|qakbot|icedid|bumblebee"),"loader / downloader",
    match(s,"remcos|njrat|asyncrat|quasar|darkcomet|backdoor|trojan"),"trojan / remote access", match(s,"worm|conficker|autorun"),"worm",
    match(s,"macro|x97m|w97m|o97m|vba"),"malicious document", match(s,"adware|pua|pup|unwanted|riskware"),"unwanted program",
    match(s,"eicar"),"test file", true(),"other")
| eval arrived_by=case(
    match(fp,"content\.outlook|inetcache|attachments|thunderbird"),"email attachment", match(fp,"downloads"),"browser download",
    match(fp,"^[d-z]:") AND NOT match(fp,"^[d-z]:.(users|program|windows)"),"removable or secondary drive", match(fp,"^\x5c\x5c"),"network share",
    match(fp,"temp|/tmp/|/dev/shm/"),"temp folder (dropped by another program)",
    match(fp,"appdata.roaming|programdata|startup|/etc/cron|/\.config/"),"persistence location",
    match(fp,"/var/www|htdocs|public_html|wwwroot|inetpub|/webapps/|/usr/share/nginx"),"web server folder",
    match(fp,"teams|telegram|whatsapp|skype"),"chat application", true(),"unknown")
| stats sum(count) as detections values(dest) as dest values(dest_bunit) as dest_bunit values(action) as action
        values(signature) as signatures by family arrived_by
| eval hosts=mvcount(dest), signatures=mvindex(signatures,0,5) | sort family - detections
```

### F4. Malware inside web server folders, by web technology

```spl
| tstats summariesonly=t count values(Malware_Attacks.action) as action min(_time) as first max(_time) as last
  from datamodel=Malware.Malware_Attacks
  where (Malware_Attacks.file_path="*/var/www*" OR Malware_Attacks.file_path="*htdocs*" OR Malware_Attacks.file_path="*public_html*"
     OR Malware_Attacks.file_path="*wwwroot*" OR Malware_Attacks.file_path="*inetpub*" OR Malware_Attacks.file_path="*webapps*"
     OR Malware_Attacks.file_path="*tomcat*" OR Malware_Attacks.file_path="*/usr/share/nginx*" OR Malware_Attacks.file_path="*wp-content*"
     OR Malware_Attacks.file_path="*/storage/app*" OR Malware_Attacks.file_path="*/storage/framework*" OR Malware_Attacks.file_path="*aspnet_client*"
     OR Malware_Attacks.file_name="*.php" OR Malware_Attacks.file_name="*.phtml" OR Malware_Attacks.file_name="*.jsp" OR Malware_Attacks.file_name="*.jspx"
     OR Malware_Attacks.file_name="*.war" OR Malware_Attacks.file_name="*.aspx" OR Malware_Attacks.file_name="*.ashx" OR Malware_Attacks.signature="*webshell*")
  by Malware_Attacks.dest Malware_Attacks.dest_bunit Malware_Attacks.signature Malware_Attacks.file_path Malware_Attacks.file_name fillnull_value="-"
| rename Malware_Attacks.* as *
| eval fp=lower(file_path."/".file_name)
| eval web_stack=case(match(fp,"wp-content"),"WordPress", match(fp,"/storage/(app|framework)|bootstrap/cache"),"Laravel",
    match(fp,"webapps|tomcat|catalina|\.(jspx?|war)$"),"Tomcat / Java", match(fp,"inetpub|wwwroot|aspnet_client|\.(aspx|ashx|asmx)$"),"IIS / ASP.NET",
    match(fp,"/usr/share/nginx"),"nginx docroot", match(fp,"/var/www|htdocs|public_html"),"Apache / nginx docroot",
    match(fp,"\.(php\d?|phtml|phar)$"),"PHP", true(),"other")
| eval where_in_site=case(match(fp,"upload|/files/|/media/|/images?/|/tmp/|/cache/|/storage/"),"writable folder (written through the application)",
    match(fp,"/(plugins|themes|modules|components|vendor)/"),"plugin / module code", true(),"application code")
| convert ctime(first) ctime(last) | sort web_stack dest
```

### F5. Who called the malicious file, and where it was downloaded from

```spl
| tstats summariesonly=t count values(Web.http_method) as methods values(Web.status) as status values(Web.src_port) as src_port
    values(Web.http_user_agent) as ua min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.status=2* OR Web.status=3*)
    [| tstats summariesonly=t count from datamodel=Malware.Malware_Attacks where Malware_Attacks.file_name=* by Malware_Attacks.file_name
     | rename Malware_Attacks.file_name as fn
     | where len(fn)>=6 AND NOT match(lower(fn),"^(index|default|main|login|setup|install|update|config)\.")
     | eval "Web.uri_path"="*/".fn | fields "Web.uri_path" | head 1000]
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path
| rename Web.* as *
| eval direction=if(match(dest_ip,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"),"REQUESTED from your server (webshell use)","DOWNLOADED by an internal host (infection source)")
| eval src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort direction first
```

### F6. What an infected host talked to (flows around the detection)

```spl
| tstats summariesonly=t count sum(Suricata.bytes_out) as bytes_out values(Suricata.src_port) as src_port values(Suricata.app) as app
    min(_time) as first max(_time) as last
  from datamodel=Flow.Suricata
  where NOT (Suricata.dest_ip=10.0.0.0/8 OR Suricata.dest_ip=172.16.0.0/12 OR Suricata.dest_ip=192.168.0.0/16)
    [| tstats summariesonly=t count from datamodel=Malware.Malware_Attacks by Malware_Attacks.dest
     | rename Malware_Attacks.dest as "Suricata.src_ip" | fields "Suricata.src_ip" | head 500]
  by Suricata.src_ip Suricata.src_bunit Suricata.dest_ip Suricata.dest_port Suricata.dest_bunit
| rename Suricata.* as *
| eventstats dc(src_ip) as hosts_using_dest by dest_ip
| where hosts_using_dest<=2
| eval MB_out=round(bytes_out/1048576,2), src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort src_ip - count
```
Outside addresses that only infected hosts use: likely command-and-control. Needs
`Malware_Attacks.dest` to be an IP address.

### F7. Hashes; exploit detections on hosts that have that vulnerability

```spl
| tstats summariesonly=t count values(Malware_Attacks.dest) as dest values(Malware_Attacks.file_name) as file_names
    values(Malware_Attacks.signature) as signature values(Malware_Attacks.dest_bunit) as dest_bunit min(_time) as first max(_time) as last
  from datamodel=Malware.Malware_Attacks where Malware_Attacks.file_hash=*
  by Malware_Attacks.file_hash
| rename Malware_Attacks.* as *
| eval hosts=mvcount(dest), masquerading=if(mvcount(file_names)>=3,"same file under several names","-"), file_names=mvindex(file_names,0,5)
| convert ctime(first) ctime(last) | sort - hosts
```
```spl
| tstats summariesonly=t count as detections max(_time) as last_detection
  from datamodel=Malware.Malware_Attacks where Malware_Attacks.signature="*CVE*"
  by Malware_Attacks.dest Malware_Attacks.dest_bunit Malware_Attacks.signature
| rename Malware_Attacks.* as *
| rex field=signature "(?i)(?<cve>CVE[-_]\d{4}[-_]\d{4,7})"
| eval cve=upper(replace(cve,"_","-")) | where isnotnull(cve)
| join type=left dest cve
    [| tstats summariesonly=t count as scanner_findings max(Vulnerabilities.cvss) as cvss
       from datamodel=Vulnerabilities.Vulnerabilities where Vulnerabilities.cve=*
       by Vulnerabilities.dest Vulnerabilities.cve
     | rename Vulnerabilities.dest as dest, Vulnerabilities.cve as cve]
| eval verdict=if(isnotnull(scanner_findings),"EXPLOIT SEEN and host is vulnerable","exploit seen, host not reported vulnerable")
| convert ctime(last_detection) | sort verdict - cvss
```

---

# Part G - Vulnerabilities.Vulnerabilities (standard CIM names)

The joins need `Vulnerabilities.dest` to be an IP address; if your scanner reports host
names, translate them with an asset lookup or the DNS map from B3.

### G1. Technology inventory from scanner findings

```spl
| tstats summariesonly=t count max(Vulnerabilities.cvss) as max_cvss values(Vulnerabilities.severity) as severity
  from datamodel=Vulnerabilities.Vulnerabilities
  by Vulnerabilities.dest Vulnerabilities.dest_bunit Vulnerabilities.signature fillnull_value="-"
| rename Vulnerabilities.* as *
| eval s=lower(signature)
| eval tech=case(
    match(s,"tomcat"),"Tomcat", match(s,"apache (http|httpd)|apache [12]\.|httpd"),"Apache httpd", match(s,"nginx"),"nginx",
    match(s,"\biis\b|internet information"),"IIS", match(s,"laravel"),"Laravel", match(s,"symfony"),"Symfony", match(s,"wordpress"),"WordPress",
    match(s,"drupal"),"Drupal", match(s,"joomla"),"Joomla", match(s,"phpmyadmin"),"phpMyAdmin", match(s,"\bphp\b"),"PHP",
    match(s,"log4j"),"Log4j", match(s,"spring"),"Spring", match(s,"struts"),"Struts", match(s,"jboss|wildfly"),"JBoss / WildFly",
    match(s,"weblogic"),"WebLogic", match(s,"\bjava\b|\bjre\b|\bjdk\b|openjdk"),"Java runtime", match(s,"\.net|asp\.net"),".NET",
    match(s,"node\.?js"),"Node.js", match(s,"python"),"Python", match(s,"jquery|bootstrap|angular"),"JavaScript library",
    match(s,"openssl"),"OpenSSL", match(s,"openssh|dropbear|\bssh\b"),"SSH", match(s,"ssl|tls|certificate|cipher"),"TLS configuration",
    match(s,"mysql|mariadb"),"MySQL / MariaDB", match(s,"postgres"),"PostgreSQL", match(s,"mongodb"),"MongoDB", match(s,"redis"),"Redis",
    match(s,"elasticsearch|kibana"),"Elastic", match(s,"sql server|mssql"),"SQL Server", match(s,"oracle"),"Oracle",
    match(s,"exchange"),"Exchange", match(s,"sharepoint"),"SharePoint", match(s,"jenkins"),"Jenkins", match(s,"gitlab"),"GitLab",
    match(s,"confluence|jira"),"Atlassian", match(s,"docker|kubernetes|containerd"),"Containers", match(s,"vmware|esxi|vcenter"),"VMware",
    match(s,"mikrotik|routeros|openwrt|fortios|cisco ios"),"Network device OS", match(s,"smb|samba"),"SMB / Samba",
    match(s,"windows"),"Windows", match(s,"linux kernel|ubuntu|debian|centos|red hat|rhel|alpine"),"Linux", true(),null())
| where isnotnull(tech)
| stats dc(signature) as findings max(max_cvss) as max_cvss values(severity) as severity values(signature) as examples by dest dest_bunit tech
| eval examples=mvindex(examples,0,2) | sort dest - max_cvss
```

### G2. Exposed to the internet AND vulnerable (patch-first list)

```spl
| tstats summariesonly=t count as web_requests values(Web.src_ip) as src_ip values(Web.dest_port) as dest_port
    values(Web.dest_bunit) as dest_bunit values(Web.site) as sites values(Web.server) as server
  from datamodel=Web.Web
  where NOT (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16) (Web.status=2* OR Web.status=3*)
  by Web.dest_ip
| rename Web.dest_ip as dest
| join type=inner dest
    [| tstats summariesonly=t dc(Vulnerabilities.signature) as findings max(Vulnerabilities.cvss) as max_cvss
         values(Vulnerabilities.cve) as cve values(Vulnerabilities.signature) as signature
       from datamodel=Vulnerabilities.Vulnerabilities
       where (Vulnerabilities.severity=critical OR Vulnerabilities.severity=high)
       by Vulnerabilities.dest | rename Vulnerabilities.dest as dest]
| eval ext_clients=mvcount(src_ip), priority=round(max_cvss*log(ext_clients+1,10),1)
| eval cve=mvindex(cve,0,9), signature=mvindex(signature,0,4), sites=mvindex(sites,0,4), src_ip=mvindex(src_ip,0,19)
| table dest dest_port dest_bunit sites server ext_clients src_ip findings max_cvss priority cve signature | sort - priority
```
The same with Flow instead of Web covers non-HTTP services: replace the outer search with
C1 filtered to `reached_from=EXTERNAL`.

### G3. Attacked AND vulnerable (the attack matches a CVE the host has)

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.url="*jndi*" OR Web.http_user_agent="*jndi*" OR Web.form_data="*jndi*" OR Web.uri_query="*class.module*" OR Web.form_data="*class.module*"
     OR Web.uri_path="*/_ignition/execute-solution*" OR Web.uri_path="*eval-stdin.php*" OR Web.uri_query="*allow_url_include*"
     OR Web.uri_path="*/cgi-bin/.%2e/*" OR Web.uri_path="*/cgi-bin/%%32%65*" OR Web.uri_path="*/functionRouter*"
     OR Web.uri_path="*/actuator/gateway/routes*" OR Web.uri_path="*autodiscover.json*" OR Web.uri_path="*/mgmt/tm/util/bash*"
     OR Web.uri_path="*/vpns/*" OR Web.uri_path="*/remote/fgt_lang*" OR Web.uri_path="*/pages/createpage-entervariables.action*"
     OR Web.uri_path="*/setup/setupadministrator.action*" OR Web.uri_path="*/wls-wsat/*" OR Web.uri_path="*/moveitisapi/*"
     OR Web.uri_path="*Telerik.Web.UI.WebResource.axd*")
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path Web.uri_query Web.status fillnull_value="-"
| rename Web.* as *
| eval u=lower(uri_path."?".uri_query)
| eval cve=case(
    match(u,"/_ignition/execute-solution"),"CVE-2021-3129", match(u,"eval-stdin\.php"),"CVE-2017-9841", match(u,"allow_url_include"),"CVE-2024-4577",
    match(u,"/cgi-bin/(\.%2e|%%32%65)"),"CVE-2021-41773", match(u,"class\.module"),"CVE-2022-22965", match(u,"/functionrouter"),"CVE-2022-22963",
    match(u,"/actuator/gateway/routes"),"CVE-2022-22947", match(u,"autodiscover\.json"),"CVE-2021-34473", match(u,"/mgmt/tm/util/bash"),"CVE-2022-1388",
    match(u,"/vpns/"),"CVE-2019-19781", match(u,"/remote/fgt_lang"),"CVE-2018-13379", match(u,"createpage-entervariables"),"CVE-2021-26084",
    match(u,"setupadministrator\.action"),"CVE-2023-22515", match(u,"/wls-wsat/"),"CVE-2017-10271", match(u,"/moveitisapi/"),"CVE-2023-34362",
    match(u,"telerik\.web\.ui\.webresource"),"CVE-2019-18935", true(),"CVE-2021-44228")
| stats sum(count) as attempts values(src_ip) as src_ip values(src_bunit) as src_bunit values(src_port) as src_port values(status) as status
        min(first) as first max(last) as last by dest_ip dest_port dest_bunit site cve
| eval dest=dest_ip
| join type=left dest cve
    [| tstats summariesonly=t count as scanner_hits max(Vulnerabilities.cvss) as cvss
       from datamodel=Vulnerabilities.Vulnerabilities where Vulnerabilities.cve=*
       by Vulnerabilities.dest Vulnerabilities.cve
     | rename Vulnerabilities.dest as dest, Vulnerabilities.cve as cve]
| eval verdict=case(isnotnull(scanner_hits) AND isnotnull(mvfind(status,"^[25]")),"1 - ATTACKED, VULNERABLE, and the server answered 2xx/5xx",
    isnotnull(scanner_hits),"2 - attacked and vulnerable", isnotnull(mvfind(status,"^2")),"3 - attacked, answered 2xx, not reported vulnerable", true(),"4 - attacked")
| eval src_ip=mvindex(src_ip,0,49), src_port=mvindex(src_port,0,19) | fields - dest
| convert ctime(first) ctime(last) | sort verdict - attempts
```

### G4. Scan coverage gap

```spl
| tstats summariesonly=t count values(Suricata.dest_port) as dest_port values(Suricata.dest_bunit) as dest_bunit values(Suricata.app) as app
  from datamodel=Flow.Suricata
  where (Suricata.dest_ip=10.0.0.0/8 OR Suricata.dest_ip=172.16.0.0/12 OR Suricata.dest_ip=192.168.0.0/16)
    Suricata.dest_port<32768 (Suricata.tcp_state=established OR Suricata.tcp_state=closed)
  by Suricata.dest_ip
| rename Suricata.dest_ip as dest
| join type=left dest
    [| tstats summariesonly=t max(_time) as last_scan dc(Vulnerabilities.signature) as findings
       from datamodel=Vulnerabilities.Vulnerabilities by Vulnerabilities.dest | rename Vulnerabilities.dest as dest]
| eval gap=case(isnull(last_scan),"never scanned", last_scan<relative_time(now(),"-30d"),"last scan older than 30 days")
| where isnotnull(gap)
| eval dest_port=mvindex(dest_port,0,29)
| convert ctime(last_scan) | sort gap - count
```
Every internal host that offers a service but has no (recent) scan result. Run the inner
search over "All time".

### G5. Age of findings; top CVEs; risk by unit; hygiene

```spl
| tstats summariesonly=t min(_time) as first_seen max(_time) as last_seen max(Vulnerabilities.cvss) as cvss values(Vulnerabilities.cve) as cve
  from datamodel=Vulnerabilities.Vulnerabilities
  by Vulnerabilities.dest Vulnerabilities.dest_bunit Vulnerabilities.signature Vulnerabilities.severity fillnull_value="-"
| rename Vulnerabilities.* as *
| eventstats max(last_seen) as host_last_scan by dest
| eval state=case(last_seen<host_last_scan-86400,"fixed (not in the latest scan)", first_seen>=relative_time(now(),"-7d"),"new this week", true(),"open")
| eval age_days=round((now()-first_seen)/86400), cve=mvindex(cve,0,4)
| where state!="open" OR (age_days>=30 AND (severity="critical" OR severity="high"))
| convert ctime(first_seen) ctime(last_seen) | sort state - cvss - age_days
```
```spl
| tstats summariesonly=t values(Vulnerabilities.dest) as dest max(Vulnerabilities.cvss) as cvss
    values(Vulnerabilities.signature) as signature values(Vulnerabilities.dest_bunit) as dest_bunit
  from datamodel=Vulnerabilities.Vulnerabilities where Vulnerabilities.cve=*
  by Vulnerabilities.cve
| rename Vulnerabilities.* as *
| eval hosts=mvcount(dest), fix_value=round(cvss*hosts), signature=mvindex(signature,0,1), dest=mvindex(dest,0,49)
| sort - fix_value | head 50
```
```spl
| tstats summariesonly=t dc(Vulnerabilities.signature) as findings max(Vulnerabilities.cvss) as max_cvss
  from datamodel=Vulnerabilities.Vulnerabilities
  by Vulnerabilities.dest_bunit Vulnerabilities.dest Vulnerabilities.severity fillnull_value="-"
| rename Vulnerabilities.* as *
| eval crit=if(severity="critical",findings,0), high=if(severity="high",findings,0)
| stats dc(dest) as hosts sum(crit) as critical sum(high) as high max(max_cvss) as worst_cvss by dest_bunit
| eval per_host=round((critical*3+high)/hosts,1) | sort - per_host
```
```spl
| tstats summariesonly=t values(Vulnerabilities.dest) as dest values(Vulnerabilities.dest_bunit) as dest_bunit
  from datamodel=Vulnerabilities.Vulnerabilities
  where (Vulnerabilities.signature="*unsupported*" OR Vulnerabilities.signature="*end of life*" OR Vulnerabilities.signature="*obsolete*"
     OR Vulnerabilities.signature="*default*password*" OR Vulnerabilities.signature="*default*credential*" OR Vulnerabilities.signature="*anonymous*"
     OR Vulnerabilities.signature="*SSLv*" OR Vulnerabilities.signature="*TLS*1.0*" OR Vulnerabilities.signature="*self-signed*"
     OR Vulnerabilities.signature="*expired*" OR Vulnerabilities.signature="*weak*cipher*" OR Vulnerabilities.signature="*directory listing*"
     OR Vulnerabilities.signature="*phpinfo*" OR Vulnerabilities.signature="*.git*" OR Vulnerabilities.signature="*backup file*"
     OR Vulnerabilities.signature="*cleartext*" OR Vulnerabilities.signature="*SMB*signing*" OR Vulnerabilities.signature="*SNMP*public*")
  by Vulnerabilities.signature
| rename Vulnerabilities.* as *
| eval s=lower(signature)
| eval group=case(match(s,"unsupported|end of life|obsolete"),"software without security updates",
    match(s,"default.*(password|credential)|anonymous|snmp.*public"),"default or missing authentication",
    match(s,"sslv|tls.*1\.0|self-signed|expired|weak.*cipher"),"weak TLS / certificates",
    match(s,"directory listing|phpinfo|\.git|backup file"),"information exposure on web servers", true(),"cleartext / unsigned protocols")
| eval hosts=mvcount(dest), dest=mvindex(dest,0,49) | sort group - hosts
```

---

# Part H - Several models together

### H1. Risk score per internal IP (one table, all evidence)

```spl
| tstats summariesonly=t dc(Malware_Attacks.signature) as n values(Malware_Attacks.signature) as detail
    from datamodel=Malware.Malware_Attacks by Malware_Attacks.dest
| rename Malware_Attacks.dest as ip | eval points=40+n*10, why="malware detected"
| append [| tstats summariesonly=t count as n values(IDS_Attacks.signature) as detail from datamodel=Intrusion_Detection.IDS_Attacks
            where (IDS_Attacks.src_ip=10.0.0.0/8 OR IDS_Attacks.src_ip=172.16.0.0/12 OR IDS_Attacks.src_ip=192.168.0.0/16)
              (IDS_Attacks.signature="*MALWARE*" OR IDS_Attacks.signature="*TROJAN*" OR IDS_Attacks.signature="*CnC*" OR IDS_Attacks.signature="*Miner*")
            by IDS_Attacks.src_ip
          | rename IDS_Attacks.src_ip as ip | eval points=40, why="IDS: malware / C2 traffic from this host"]
| append [| tstats summariesonly=t count as n values(IDS_Attacks.signature) as detail from datamodel=Intrusion_Detection.IDS_Attacks
            where IDS_Attacks.http.status=2* (IDS_Attacks.signature="*EXPLOIT*" OR IDS_Attacks.signature="*WEB_*" OR IDS_Attacks.signature="*CVE*")
            by IDS_Attacks.dest
          | rename IDS_Attacks.dest as ip | eval points=30, why="IDS: exploit answered with HTTP 2xx"]
| append [| inputlookup web_attack_hits.csv | search result="SUCCESS 2xx" attack IN ("log4shell","cmd_injection","code_injection","traversal_lfi","deserialization","ognl_spring")
          | stats count as n values(attack) as detail by dest_ip | rename dest_ip as ip | eval points=30, why="Web: dangerous attack answered 2xx"]
| append [| tstats summariesonly=t dc(Vulnerabilities.signature) as n values(Vulnerabilities.cve) as detail
            from datamodel=Vulnerabilities.Vulnerabilities where Vulnerabilities.severity=critical by Vulnerabilities.dest
          | rename Vulnerabilities.dest as ip | eval points=if(n>=5,20,n*4), why="critical vulnerabilities"]
| append [| tstats summariesonly=t count as n values(Suricata.dest_port) as detail from datamodel=Flow.Suricata
            where (Suricata.src_ip=10.0.0.0/8 OR Suricata.src_ip=172.16.0.0/12 OR Suricata.src_ip=192.168.0.0/16)
              NOT (Suricata.dest_ip=10.0.0.0/8 OR Suricata.dest_ip=172.16.0.0/12 OR Suricata.dest_ip=192.168.0.0/16)
              (Suricata.dest_port=21116 OR Suricata.dest_port=21117 OR Suricata.dest_port=5938 OR Suricata.dest_port=7070 OR Suricata.dest_port=9001
               OR Suricata.dest_port=1080 OR Suricata.dest_port=3333 OR Suricata.dest_port=4444 OR Suricata.dest_port=14444 OR Suricata.dest_port=1389
               OR Suricata.dest_port=1099 OR Suricata.dest_port=445 OR Suricata.dest_port=3389)
            by Suricata.src_ip
          | rename Suricata.src_ip as ip | eval points=15, why="Flow: remote-access / Tor / mining / callback port to the internet"]
| append [| tstats summariesonly=t count as n values(DNS.query) as detail from datamodel=Network_Resolution.DNS
            where (DNS.host_addr="0.0.0.0" OR DNS.host_addr=127.0.0.0/8) NOT DNS.query="localhost*" by DNS.src
          | rename DNS.src as ip | eval points=10, why="DNS: keeps asking for sinkholed names"]
| where match(ip,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")
| eval detail=mvindex(detail,0,4)
| stats sum(points) as risk dc(why) as sources values(why) as why values(detail) as detail by ip
| sort - risk - sources
```
Hosts with evidence in several unrelated models (`sources` 3 or more) come first: one
signal can be noise, three is an incident. Adjust the points to your taste.

### H2. Did any internal host contact an attacker's server? (proof that an exploit ran)

```spl
| tstats summariesonly=t count values(Suricata.src_port) as src_port values(Suricata.app) as app values(Suricata.tcp_state) as tcp_state
    sum(Suricata.bytes_in) as bytes_in min(_time) as first max(_time) as last
  from datamodel=Flow.Suricata
  where [| inputlookup web_iocs.csv | where match(ioc_host,"^[\d.]+$") | dedup ioc_host
         | rename ioc_host as "Suricata.dest_ip" | fields "Suricata.dest_ip"]
  by Suricata.src_ip Suricata.src_bunit Suricata.dest_ip Suricata.dest_port Suricata.dest_bunit
| rename Suricata.* as *
| eval connected=if(isnotnull(mvfind(tcp_state,"established|closed|fin")) OR bytes_in>0,"YES - the attacker's server answered","tried, no answer")
| eval src_port=mvindex(src_port,0,19)
| convert ctime(first) ctime(last) | sort - connected first
```
For IOCs that are names, ask DNS and Web:
```spl
| tstats summariesonly=t count values(DNS.host_addr) as host_addr min(_time) as first max(_time) as last
  from datamodel=Network_Resolution.DNS
  where [| inputlookup web_iocs.csv | where NOT match(ioc_host,"^[\d.]+$") | dedup ioc_host
         | rename ioc_host as "DNS.query" | fields "DNS.query"]
  by DNS.src DNS.src_bunit DNS.query
| convert ctime(first) ctime(last)
```
A server that was attacked in A2.1 and then connected to the LDAP / HTTP host named inside
the payload executed it. This is the strongest single finding these packs can produce.

### H3. SSH builds, routers, musl systems, Alpine

SSH software per server (needs Suricata `event_type=ssh` in the raw index; `index=suricata`
is a placeholder):
```spl
index=suricata event_type=ssh
| rename ssh.server.software_version as srv, ssh.client.software_version as cli
| eval kind=case(
    match(srv,"(?i)dropbear"),"Dropbear: router / embedded (OpenWrt, busybox)", match(srv,"(?i)rosssh"),"MikroTik RouterOS",
    match(srv,"(?i)cisco|comware|huawei|forti|zyxel"),"network vendor", match(srv,"(?i)for_windows"),"Windows",
    match(srv,"(?i)debian|ubuntu|freebsd|raspbian"),"distro-tagged OpenSSH",
    match(srv,"^OpenSSH_"),"plain OpenSSH: Alpine, RHEL, Arch (confirm below)")
| stats count values(src_ip) as src_ip values(cli) as client_builds by dest_ip dest_port srv kind
| eval src_ip=mvindex(src_ip,0,49)
```
Alpine ships OpenSSH with no distro suffix, so the banner alone is not proof. `Go`,
`libssh`, `paramiko` or `dropbear` among `client_builds` are tools and devices, not people.

Update, time and package traffic (the strongest signal):
```spl
index=stream sourcetype=stream:dns (TERM(dl-cdn.alpinelinux.org) OR TERM(downloads.openwrt.org) OR TERM(0.openwrt.pool.ntp.org)
  OR TERM(1.openwrt.pool.ntp.org) OR TERM(0.alpine.pool.ntp.org) OR TERM(1.alpine.pool.ntp.org)
  OR TERM(upgrade.mikrotik.com) OR TERM(cloud.mikrotik.com))
| stats count values(query{}) as names min(_time) as first max(_time) as last by src_ip src_bunit
| eval os=case(match(mvjoin(names," "),"alpine"),"Alpine", match(mvjoin(names," "),"openwrt"),"OpenWrt", true(),"MikroTik")
| convert ctime(first) ctime(last)
```
```spl
index=stream sourcetype=stream:http (uri_path="*/APKINDEX.tar.gz" OR uri_path="*/Packages.gz" OR uri_path="/cgi-bin/luci*"
  OR TERM(uclient-fetch) OR http_user_agent="Wget")
| rex field=uri_path "/alpine/(?<alpine_ver>v[\d.]+|edge)/\w+/(?<arch>[^/]+)/"
| rex field=uri_path "/releases/(?<openwrt_ver>[\d.]+)/targets/(?<chipset>[^/]+/[^/]+)/"
| stats count values(alpine_ver) as alpine_ver values(arch) as arch values(openwrt_ver) as openwrt_ver values(chipset) as chipset
        values(http_user_agent) as ua values(status) as status by src_ip dest_ip dest_port site
```
musl resolver behaviour (same question to every configured resolver at once, one port):
```spl
index=stream sourcetype=stream:dns "message_type{}"=QUERY
| bin _time span=1s
| stats values(dest_ip) as resolvers by _time src_ip src_port "query{}"
| where mvcount(resolvers)>=2
| stats count as parallel_bursts dc("query{}") as names values(resolvers) as resolvers by src_ip
| where parallel_bursts>=20 | sort - parallel_bursts
```
Routers running dnsmasq in all-servers mode look the same; hosts with one resolver never
appear. A host in two or more of these four results is a confident match.

### H4. One IP, every data model

```spl
| tstats summariesonly=t count values(Web.site) as detail from datamodel=Web.Web where Web.dest_ip="<IP>" by Web.dest_port Web.status
| eval source="Web: serves", key=tostring('Web.dest_port')." status ".'Web.status' | fields source key count detail
| append [| tstats summariesonly=t count values(Web.status) as detail from datamodel=Web.Web where Web.src_ip="<IP>" by Web.site
          | sort - count | head 20 | eval source="Web: visits", key='Web.site' | fields source key count detail]
| append [| tstats summariesonly=t count from datamodel=Network_Resolution.DNS where DNS.src="<IP>" by DNS.query
          | sort - count | head 20 | eval source="DNS: asks", key='DNS.query' | fields source key count]
| append [| tstats summariesonly=t count values(DNS.src) as detail from datamodel=Network_Resolution.DNS where DNS.host_addr="<IP>" by DNS.query
          | eval source="DNS: named as", key='DNS.query' | fields source key count detail]
| append [| tstats summariesonly=t count values(Suricata.src_ip) as detail from datamodel=Flow.Suricata
            where Suricata.dest_ip="<IP>" (Suricata.tcp_state=established OR Suricata.tcp_state=closed) by Suricata.dest_port Suricata.app
          | eval source="Flow: listens", key=tostring('Suricata.dest_port')." ".'Suricata.app' | fields source key count detail]
| append [| tstats summariesonly=t count values(Suricata.dest_port) as detail from datamodel=Flow.Suricata where Suricata.src_ip="<IP>" by Suricata.dest_ip
          | sort - count | head 20 | eval source="Flow: connects to", key='Suricata.dest_ip' | fields source key count detail]
| append [| tstats summariesonly=t count values(IDS_Attacks.src_ip) as detail from datamodel=Intrusion_Detection.IDS_Attacks where IDS_Attacks.dest="<IP>" by IDS_Attacks.signature
          | eval source="IDS: attacked with", key='IDS_Attacks.signature' | fields source key count detail]
| append [| tstats summariesonly=t count values(IDS_Attacks.dest) as detail from datamodel=Intrusion_Detection.IDS_Attacks where IDS_Attacks.src_ip="<IP>" by IDS_Attacks.signature
          | eval source="IDS: triggered", key='IDS_Attacks.signature' | fields source key count detail]
| append [| tstats summariesonly=t count values(Malware_Attacks.action) as detail from datamodel=Malware.Malware_Attacks where Malware_Attacks.dest="<IP>" by Malware_Attacks.signature
          | eval source="Malware", key='Malware_Attacks.signature' | fields source key count detail]
| append [| tstats summariesonly=t count values(Vulnerabilities.cve) as detail from datamodel=Vulnerabilities.Vulnerabilities where Vulnerabilities.dest="<IP>" by Vulnerabilities.signature Vulnerabilities.severity
          | eval source="Vulnerability (".'Vulnerabilities.severity'.")", key='Vulnerabilities.signature' | fields source key count detail]
| append [| tstats summariesonly=t count values(Email.dest) as detail from datamodel=Email.Email where Email.src="<IP>" by Email.user
          | eval source="Email: sends as", key='Email.user' | fields source key count detail]
| eval detail=mvindex(detail,0,9)
| table source key count detail
```
Replace `<IP>` eleven times.

---

# Part I - Raw index and tsidx (`TERM` / `PREFIX`)

Splunk stores raw text split at **major breakers** (space, quotes, `?`, `&`, `;`, `{}`,
`[]`, `()`, `<>`, `|`, `,` and their URL-encoded forms). In `stream:http` JSON a value
between quotes is one term, and every `name=value` of a query string or of `form_data` is
its own term. So `PREFIX(password=)` groups values straight from the index files without
reading events. It cannot see inside a path such as `/a/../../etc/passwd` (one term): use
A2.1 for that.

Everything about one IP in the raw events (status, sizes, redirects, bodies):
```spl
index=stream sourcetype=stream:http (src_ip=<IP> OR dest_ip=<IP>)
| eval url=site.uri_path.if(isnotnull(uri_query) AND uri_query!="","?".uri_query,"")
| table _time src_ip src_port dest_ip dest_port http_method url status bytes_in bytes_out
        http_user_agent http_referrer http_content_type server location form_data
| sort 0 _time
```
Every log that mentions an IP or a name (seconds, even over months):
```spl
| tstats count min(_time) as first max(_time) as last where index=* TERM(<IP-or-name>) by index sourcetype host
| convert ctime(first) ctime(last)
```
Hidden files and folders requested:
```spl
| tstats count min(_time) as first max(_time) as last where index=stream sourcetype=stream:http PREFIX(/.) by PREFIX(/.)
| rename "/." as hidden_path | sort - count
```
Same with `PREFIX(/actuator)`, `PREFIX(/cgi-bin/)`, `PREFIX(/wp-)`, `PREFIX(/_ignition)`,
`PREFIX(/manager/)`, `PREFIX(/telescope)`.

Log4Shell, plain and URL-encoded:
```spl
| tstats count where index=stream sourcetype=stream:http (PREFIX(jndi:) OR TERM(%24%7bjndi)) by PREFIX(jndi:) host
```
Parameters that carry a URL (SSRF, remote include, open redirect); repeat with
`redirect=`, `next=`, `return=`, `file=`, `page=`, `target=`:
```spl
| tstats count where index=stream sourcetype=stream:http PREFIX(url=http) by PREFIX(url=)
| rename "url=" as value | sort - count
```
Webshell command fields:
```spl
| tstats count where index=stream sourcetype=stream:http (PREFIX(cmd=) OR PREFIX(z0=) OR PREFIX(exec=)) by PREFIX(cmd=)
```
Framework tokens (which sourcetypes and hosts carry Laravel, Django, ASP.NET forms):
```spl
| tstats count where index=stream sourcetype=stream:http (PREFIX(_token=) OR PREFIX(csrfmiddlewaretoken=) OR PREFIX(__VIEWSTATE=)) by host
```
Passwords in query strings and form bodies (masked); repeat with `passwd=`, `pwd=`,
`pass=`, `token=`, `api_key=`:
```spl
| tstats count min(_time) as first max(_time) as last where index=stream sourcetype=stream:http PREFIX(password=) by PREFIX(password=)
| eval value=substr('password=',1,2)."***" | fields - "password="
| stats sum(count) as hits min(first) as first max(last) as last by value
```
`by PREFIX(x=)` drops events without that term: one `PREFIX` per `by`.

Dropbear versions and SSH tool clients from the Suricata index:
```spl
| tstats count where index=suricata PREFIX(dropbear_) by PREFIX(dropbear_) host
```

---

# What to schedule

| Search | Schedule | Alert when |
|---|---|---|
| A1.7 exposed files | daily | `EXPOSED` reached from `EXTERNAL` |
| A1.8 new listeners, new unit pairs | daily | any new row |
| A2.1 attacks (writes the lookup) | hourly | `SUCCESS 2xx` / `5xx`, or any internal source |
| A2.2 technology attacks | hourly | `SUCCESS 2xx` |
| A2.3 attacker follow-up, A6 IOCs, H2 callback | hourly, after A2.1 | any row in H2 |
| A2.6 login guessing | 10 min | `likely_success=YES` |
| A2.7 access bypass, A2.8 new script paths | daily | any row |
| A2.10 timed SQL injection, A2.11 upload then execute | hourly | `CONFIRMED`; any row |
| A3.1 - A3.3 webshells, commands, tunnels | daily / hourly | `ran=YES`; any tunnel row |
| A5.1 downloads, A5.2 destinations | hourly | `type_mismatch`, `tunnel_service`, `webhook_oast` |
| A5.6 C2 | daily | any row |
| B1 remote-access tools | daily | on a server |
| B5 dangling CNAME, B6 rebinding / bypass | daily | any new row |
| C2 protocol on the wrong port | hourly | any row |
| C3 scans, C4 lateral movement | 10 min / hourly | `INTERNAL` source |
| C5 data leaving, C6 risky ports | daily / hourly | LDAP / RMI callback, direct SMTP, big one-host upload |
| C8 new listening services | daily | any new row |
| D1 exploit with HTTP 2xx | 15 min | `NOT BLOCKED` |
| D2, D3 internal sources; victim then attacker | hourly | group 1 rows; any row in D3 |
| D7 sensor silence | hourly | `hours_silent` above normal |
| E2 mail login guessing | 10 min | `broke_in=YES` |
| E4 rejections | daily | your server on a blocklist |
| E5 direct SMTP, E7 link clicks | hourly | new host; `posted_data=YES` |
| F1 not stopped / reinfection, F5 callers | hourly | any row |
| G2 exposed and vulnerable, G4 scan gap | weekly | new host |
| G3 attacked and vulnerable | hourly | verdict 1 or 2 |
| H1 risk score | daily | `sources` 3 or more |
