# Data model hunting, part 2 - Splunk 8.2.2

New queries (nothing repeated from `web-datamodel-hunting.md`) for:

| Part | Data model | Focus |
|---|---|---|
| A | `Web.Web` | technology discovery, technology-specific attacks (Laravel, PHP, Tomcat, Java, nginx, Apache, IIS, Node, Python), creative hunts |
| B | `Network_Resolution.DNS` | technology discovery from DNS, security hunts, DNS + Web joins |
| C | `Malware.Malware_Attacks` | infections, webshell files, source of the malware |
| D | `Email.All_Email` | phishing, who clicked, exfiltration, technology discovery from mail |
| E | `Vulnerabilities.Vulnerabilities` | exposed + vulnerable, attacked + vulnerable, scan gaps |
| F | other models | services by port, default certificates, IDS signatures, one-IP card |

Rules followed in every query:

* **No macros.** Every query is standalone, copy and paste. Internal ranges are written
  inline as `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`; add your DMZ / public ranges
  next to them. If CIDR in `tstats where` gives no rows on your version, replace it with
  wildcards (`Web.src_ip="10.*"`).
* **Web output always carries** `src_ip src_bunit src_port dest_ip dest_port dest_bunit`.
  `src_port` is collected with `values()` and cut to 5 values; it is never a `by` field
  (client ports are random, grouping by them would explode the result).
* tstats first with a narrow `where`, heavy `eval` / `rex` only on the small result.
* `fillnull_value="-"` wherever an optional field is in `by`.

Names used: DNS = `datamodel=Network_Resolution.DNS` with prefix `DNS.` (if yours is
called `DNS_Resolution`, change only the name after `datamodel=`). Malware, Email and
Vulnerabilities use the **standard CIM field names**; run the check query at the start of
each part and rename if yours differ.

---

# Part A - Web.Web

## A1. Technology discovery

### A1.1 Server banner parser (product, version, OS, modules)

```spl
| tstats summariesonly=t count dc(Web.src_ip) as clients values(Web.src_bunit) as src_bunit
    values(Web.site) as sites min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where Web.server=*
  by Web.dest_ip Web.dest_port Web.dest_bunit Web.server fillnull_value="-"
| rename Web.* as *
| rex field=server max_match=10 "(?<component>[A-Za-z][\w.+-]*/\d[\w.-]*)"
| rex field=server "\((?<os_hint>[^)]+)\)"
| eval s=lower(server)
| eval family=case(
    match(s,"apache-coyote|tomcat"),"Tomcat",
    match(s,"^apache|httpd"),"Apache httpd",
    match(s,"openresty"),"OpenResty (nginx + Lua)",
    match(s,"tengine"),"Tengine (nginx fork)",
    match(s,"nginx"),"nginx",
    match(s,"microsoft-iis"),"IIS",
    match(s,"microsoft-httpapi"),"HTTP.sys service",
    match(s,"kestrel"),"ASP.NET Core Kestrel",
    match(s,"jetty"),"Jetty",
    match(s,"undertow|wildfly|jboss"),"WildFly / JBoss",
    match(s,"weblogic"),"WebLogic",
    match(s,"websphere"),"WebSphere",
    match(s,"glassfish|payara"),"GlassFish",
    match(s,"gunicorn|uvicorn|hypercorn|waitress|daphne|tornado|twisted|cherrypy"),"Python app server",
    match(s,"werkzeug"),"Flask dev server",
    match(s,"simplehttp|basehttp|wsgiserver"),"Python built-in server",
    match(s,"php/|php-cli|php \d"),"PHP built-in server",
    match(s,"puma|unicorn|thin|webrick|passenger"),"Ruby app server",
    match(s,"cowboy|mochiweb|yaws"),"Erlang / Elixir",
    match(s,"caddy"),"Caddy",
    match(s,"lighttpd"),"lighttpd",
    match(s,"litespeed"),"LiteSpeed",
    match(s,"envoy|istio"),"Envoy / Istio",
    match(s,"varnish|squid|ats/|trafficserver"),"cache / proxy",
    match(s,"cloudflare|akamai|arvancloud|sucuri|imperva|incapsula|cloudfront|fastly|bigip|awselb|netscaler"),"CDN / WAF / load balancer",
    match(s,"miniserv"),"Webmin",
    match(s,"mikrotik|routeros"),"MikroTik",
    match(s,"goahead|boa/|rompager|uc-httpd|mini_httpd|thttpd|micro_httpd|app-webs|dnvrs-webs|webs$|allegro|virata|zk web"),"embedded / IoT",
    match(s,"minio"),"MinIO",
    match(s,"splunkd"),"Splunk",
    match(s,"synapse"),"Matrix Synapse",
    true(),"other")
| eval zone=if(match(dest_ip,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"),"internal","external")
| stats sum(count) as requests max(clients) as clients values(src_bunit) as src_bunit values(component) as components
        values(os_hint) as os_hint values(sites) as sites min(first) as first max(last) as last
        by zone family dest_ip dest_port dest_bunit
| eval sites=mvindex(sites,0,4)
| convert ctime(first) ctime(last) | sort zone family dest_ip
```
`components` splits a banner such as `Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f PHP/7.4.3`
into `Apache/2.4.41`, `OpenSSL/1.1.1f`, `PHP/7.4.3`; `os_hint` gives `Ubuntu`. One row per
listening web service: this is your web server inventory with versions.

### A1.2 Technology by URL paths (frameworks, CMS, consoles, infrastructure APIs)

```spl
| tstats summariesonly=t count dc(Web.src_ip) as clients values(Web.src_bunit) as src_bunit values(Web.server) as server
  from datamodel=Web.Web
  where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
    (Web.uri_path="*.php" OR Web.uri_path="*.jsp" OR Web.uri_path="*.jspx" OR Web.uri_path="*.do" OR Web.uri_path="*.action"
     OR Web.uri_path="*.aspx" OR Web.uri_path="*.ashx" OR Web.uri_path="*.asmx" OR Web.uri_path="*.axd" OR Web.uri_path="*.svc"
     OR Web.uri_path="*.xhtml" OR Web.uri_path="*.jsf" OR Web.uri_path="*.jspa" OR Web.uri_path="*.cfm" OR Web.uri_path="*.pl" OR Web.uri_path="*.cgi"
     OR Web.uri_path="/_ignition/*" OR Web.uri_path="/telescope*" OR Web.uri_path="/horizon*" OR Web.uri_path="/livewire/*"
     OR Web.uri_path="/sanctum/*" OR Web.uri_path="/_debugbar/*" OR Web.uri_path="/nova-api/*" OR Web.uri_path="/broadcasting/*"
     OR Web.uri_path="/_profiler*" OR Web.uri_path="/_wdt/*" OR Web.uri_path="/bundles/*"
     OR Web.uri_path="/wp-content/*" OR Web.uri_path="/wp-includes/*" OR Web.uri_path="/wp-json/*" OR Web.uri_path="/wp-admin/*"
     OR Web.uri_path="/sites/default/*" OR Web.uri_path="/sites/all/*" OR Web.uri_path="/core/misc/*"
     OR Web.uri_path="/administrator/*" OR Web.uri_path="/components/com_*" OR Web.uri_path="/media/jui/*"
     OR Web.uri_path="/pub/static/*" OR Web.uri_path="/rest/V1/*"
     OR Web.uri_path="/manager/*" OR Web.uri_path="/host-manager/*" OR Web.uri_path="*;jsessionid=*"
     OR Web.uri_path="/actuator*" OR Web.uri_path="*/api-docs*" OR Web.uri_path="*/swagger*" OR Web.uri_path="*/javax.faces.resource/*"
     OR Web.uri_path="/_blazor*" OR Web.uri_path="/signalr/*" OR Web.uri_path="/_framework/*" OR Web.uri_path="/_layouts/*" OR Web.uri_path="/_vti_bin/*"
     OR Web.uri_path="/_next/*" OR Web.uri_path="/_nuxt/*" OR Web.uri_path="/socket.io/*"
     OR Web.uri_path="/static/admin/*" OR Web.uri_path="/__debug__/*" OR Web.uri_path="/rails/*" OR Web.uri_path="/packs/*"
     OR Web.uri_path="*/graphql*" OR Web.uri_path="/_matrix/*"
     OR Web.uri_path="/api/v1/namespaces*" OR Web.uri_path="/apis/*" OR Web.uri_path="/v2/_catalog*" OR Web.uri_path="*/containers/json*"
     OR Web.uri_path="/_cat/*" OR Web.uri_path="/_cluster/*" OR Web.uri_path="/api/v1/query*" OR Web.uri_path="/metrics"
     OR Web.uri_path="/v1/sys/*" OR Web.uri_path="/v1/agent/*" OR Web.uri_path="/v1/kv/*" OR Web.uri_path="/api/v4/*"
     OR Web.uri_path="/api/kernels*" OR Web.uri_path="/api/overview*" OR Web.uri_path="/ws/v1/cluster*" OR Web.uri_path="/solr/*"
     OR Web.uri_path="/jenkins/*" OR Web.uri_path="/crumbIssuer*" OR Web.uri_path="/service/rest/*" OR Web.uri_path="/artifactory/*"
     OR Web.uri_path="/zabbix/*" OR Web.uri_path="*api_jsonrpc.php" OR Web.uri_path="/rest/api/*" OR Web.uri_path="/sap/*" OR Web.uri_path="/OA_HTML/*"
     OR Web.uri_path="/adfs/*" OR Web.uri_path="/realms/*" OR Web.uri_path="/auth/realms/*" OR Web.uri_path="/minio/*"
     OR Web.uri_path="/grafana/*" OR Web.uri_path="/api/dashboards/*" OR Web.uri_path="/app/kibana*" OR Web.uri_path="/phpmyadmin/*"
     OR Web.uri_path="/pgadmin*" OR Web.uri_path="/roundcube/*" OR Web.uri_path="/owa/*" OR Web.uri_path="/remote.php/*"
     OR Web.uri_path="/guacamole/*" OR Web.uri_path="/nagios/*" OR Web.uri_path="/cacti/*" OR Web.uri_path="/nginx_status*" OR Web.uri_path="/server-status*")
  by Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path fillnull_value="-"
| rename Web.* as *
| eval p=lower(uri_path)
| eval tech=case(
    match(p,"^/(_ignition|telescope|horizon|livewire|sanctum|_debugbar|nova-api|broadcasting)"),"Laravel",
    match(p,"^/(_profiler|_wdt|bundles)/?"),"Symfony",
    match(p,"^/wp-(content|includes|json|admin)"),"WordPress",
    match(p,"^/(sites/(default|all)|core/misc)/"),"Drupal",
    match(p,"^/(administrator|components/com_|media/jui)"),"Joomla",
    match(p,"^/(pub/static|rest/v1)/"),"Magento",
    match(p,"^/(manager|host-manager)/|;jsessionid=|\.jspx?$"),"Tomcat / JSP",
    match(p,"\.(do|action)$"),"Struts / Java MVC",
    match(p,"^/actuator"),"Spring Boot",
    match(p,"javax\.faces\.resource|\.(xhtml|jsf)$"),"JSF",
    match(p,"\.jspa$|^/rest/api/"),"Atlassian (Jira / Confluence)",
    match(p,"^/(_layouts|_vti_bin)/"),"SharePoint",
    match(p,"^/(_blazor|signalr|_framework)"),"ASP.NET Core / SignalR / Blazor",
    match(p,"\.(aspx|ashx|asmx|axd|svc)$"),"ASP.NET",
    match(p,"^/_next/"),"Next.js",
    match(p,"^/_nuxt/"),"Nuxt",
    match(p,"^/socket\.io/"),"Node socket.io",
    match(p,"^/(static/admin|__debug__)/"),"Django",
    match(p,"^/(rails|packs)/"),"Ruby on Rails",
    match(p,"graphql"),"GraphQL API",
    match(p,"api-docs|swagger"),"OpenAPI / Swagger",
    match(p,"^/_matrix/"),"Matrix homeserver",
    match(p,"^/(api/v1/namespaces|apis/)"),"Kubernetes API",
    match(p,"^/v2/_catalog"),"Docker registry",
    match(p,"/containers/json"),"Docker API",
    match(p,"^/_(cat|cluster)/"),"Elasticsearch",
    match(p,"^/(api/v1/query|metrics$)"),"Prometheus / exporter",
    match(p,"^/v1/sys/"),"Vault",
    match(p,"^/v1/(agent|kv)/"),"Consul",
    match(p,"^/api/v4/"),"GitLab",
    match(p,"^/api/kernels"),"Jupyter",
    match(p,"^/api/overview"),"RabbitMQ management",
    match(p,"^/ws/v1/cluster"),"Hadoop YARN",
    match(p,"^/solr/"),"Solr",
    match(p,"^/(jenkins/|crumbissuer)"),"Jenkins",
    match(p,"^/service/rest/"),"Nexus",
    match(p,"^/artifactory/"),"Artifactory",
    match(p,"^/zabbix/|api_jsonrpc\.php$"),"Zabbix",
    match(p,"^/sap/"),"SAP",
    match(p,"^/oa_html/"),"Oracle E-Business",
    match(p,"^/adfs/"),"ADFS",
    match(p,"^/(auth/)?realms/"),"Keycloak",
    match(p,"^/minio/"),"MinIO",
    match(p,"^/(grafana/|api/dashboards/)"),"Grafana",
    match(p,"^/app/kibana"),"Kibana",
    match(p,"^/phpmyadmin/"),"phpMyAdmin",
    match(p,"^/pgadmin"),"pgAdmin",
    match(p,"^/roundcube/"),"Roundcube",
    match(p,"^/owa/"),"Exchange OWA",
    match(p,"^/remote\.php/"),"Nextcloud / ownCloud",
    match(p,"^/guacamole/"),"Guacamole",
    match(p,"^/(nagios|cacti)/"),"Nagios / Cacti",
    match(p,"^/nginx_status"),"nginx status page",
    match(p,"^/server-status"),"Apache status page",
    match(p,"\.(cfm)$"),"ColdFusion",
    match(p,"\.(pl|cgi)$"),"Perl / CGI",
    match(p,"\.php$"),"PHP")
| where isnotnull(tech)
| stats sum(count) as requests max(clients) as clients values(src_bunit) as src_bunit values(server) as server
        dc(uri_path) as paths values(uri_path) as sample_paths by dest_ip dest_port dest_bunit site tech
| eval sample_paths=mvindex(sample_paths,0,3)
| sort dest_ip tech
```
Read each row as "this server runs this technology". A server with `PHP` + `Laravel` +
banner `nginx` is an nginx / PHP-FPM / Laravel stack. Infrastructure rows (Kubernetes,
Docker API, Vault, Consul, Elasticsearch) reached from user networks deserve a second look.

### A1.3 Technology by hidden form fields and parameters

Frameworks put their own CSRF / state fields in every form:
```spl
| tstats summariesonly=t count dc(Web.src_ip) as clients values(Web.src_bunit) as src_bunit
  from datamodel=Web.Web
  where (Web.form_data="*_token=*" OR Web.form_data="*csrfmiddlewaretoken*" OR Web.form_data="*authenticity_token*"
     OR Web.form_data="*__VIEWSTATE*" OR Web.form_data="*__RequestVerificationToken*" OR Web.form_data="*javax.faces.ViewState*"
     OR Web.form_data="*_wpnonce*" OR Web.form_data="*form_build_id*" OR Web.form_data="*csrf_test_name*"
     OR Web.form_data="*_csrf=*" OR Web.form_data="*_csrf_token*" OR Web.form_data="*YII_CSRF_TOKEN*" OR Web.form_data="*_csrf-frontend*"
     OR Web.form_data="*struts.token*" OR Web.form_data="*org.apache.struts*" OR Web.form_data="*form_key=*"
     OR Web.form_data="*option=com_*" OR Web.uri_query="*option=com_*" OR Web.uri_query="*sap-client*" OR Web.uri_query="*PHPSESSID*"
     OR Web.uri_query="*wicket*" OR Web.uri_query="*XDEBUG_SESSION*")
  by Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path Web.uri_query Web.form_data fillnull_value="-"
| rename Web.* as *
| eval f=uri_query."&".form_data
| eval tech=case(
    match(f,"csrfmiddlewaretoken"),"Django",
    match(f,"authenticity_token"),"Ruby on Rails",
    match(f,"__RequestVerificationToken"),"ASP.NET MVC / Core",
    match(f,"__VIEWSTATE"),"ASP.NET WebForms",
    match(f,"javax\.faces\.ViewState"),"JSF",
    match(f,"_wpnonce"),"WordPress",
    match(f,"form_build_id"),"Drupal",
    match(f,"csrf_test_name"),"CodeIgniter",
    match(f,"YII_CSRF_TOKEN|_csrf-frontend|_csrf-backend"),"Yii",
    match(f,"_csrf_token"),"Symfony",
    match(f,"struts\.token|org\.apache\.struts"),"Struts",
    match(f,"form_key="),"Magento",
    match(f,"option=com_"),"Joomla",
    match(f,"sap-client"),"SAP",
    match(f,"wicket"),"Apache Wicket",
    match(f,"(^|&)_csrf="),"Spring Security",
    match(f,"(^|&)_token="),"Laravel",
    match(f,"PHPSESSID|XDEBUG_SESSION"),"PHP")
| where isnotnull(tech)
| eval viewstate_plain=if(match(f,"__VIEWSTATE=(%2F|/)w") AND NOT match(f,"__VIEWSTATEENCRYPTED=[^&]"),"check MAC","-")
| stats sum(count) as posts max(clients) as clients values(src_bunit) as src_bunit values(uri_path) as sample_paths
        values(viewstate_plain) as viewstate by dest_ip dest_port dest_bunit site tech
| eval sample_paths=mvindex(sample_paths,0,3) | sort dest_ip tech
```
Works even when the server hides its banner and uses clean URLs.

### A1.4 Technology from user agents (clients, and servers' own outbound requests)

A server that makes HTTP requests announces its own stack in the user agent
(`WordPress/6.4; https://site`, `GuzzleHttp/7` = PHP, `Apache-HttpClient` = Java...).
```spl
| tstats summariesonly=t count dc(Web.dest_ip) as dests values(Web.dest_port) as dest_port
    values(Web.dest_bunit) as dest_bunit values(Web.src_port) as src_port min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16) Web.http_user_agent=*
  by Web.src_ip Web.src_bunit Web.src_category Web.http_user_agent fillnull_value="-"
| rename Web.* as *
| eval ua=http_user_agent
| eval kind=case(
    match(ua,"^WordPress/"),"server: WordPress",
    match(ua,"(?i)drupal"),"server: Drupal",
    match(ua,"(?i)joomla"),"server: Joomla",
    match(ua,"(?i)guzzlehttp|symfony httpclient|^php/|laminas|zend_http"),"server: PHP app",
    match(ua,"(?i)apache-httpclient|^java/|jakarta|okhttp|reactornetty|jersey|resttemplate|spring"),"server/app: Java",
    match(ua,"(?i)python-requests|python-urllib|aiohttp|httpx|urllib3|scrapy"),"app: Python",
    match(ua,"(?i)node-fetch|axios|undici|^got |^node"),"app: Node.js",
    match(ua,"(?i)go-http-client|^go-|resty"),"app: Go",
    match(ua,"(?i)^ruby|faraday|httparty|rest-client"),"app: Ruby",
    match(ua,"(?i)restsharp|\.net|dotnet|httpclient/"),"app: .NET",
    match(ua,"(?i)^composer/"),"dev: PHP Composer",
    match(ua,"(?i)^(pip|uv|poetry|conda)/"),"dev: Python packages",
    match(ua,"(?i)^(npm|yarn|pnpm)/"),"dev: Node packages",
    match(ua,"(?i)apache-maven|gradle|ivy/"),"dev: Java build",
    match(ua,"(?i)^cargo"),"dev: Rust",
    match(ua,"(?i)nuget"),"dev: .NET packages",
    match(ua,"(?i)^(docker|containerd|podman|skopeo|buildkit|cri-o)"),"infra: containers",
    match(ua,"(?i)kubectl|kubelet|kube-|helm/|argocd"),"infra: Kubernetes",
    match(ua,"(?i)terraform|ansible|puppet|chef|salt"),"infra: automation",
    match(ua,"(?i)aws-cli|aws-sdk|boto|azsdk|azure-cli|gcloud|google-cloud-sdk"),"infra: cloud SDK",
    match(ua,"(?i)debian apt|apt-http|urlgrabber|yum|libdnf|zypp|pacman|apk-tools|pkg/"),"os: Linux package manager",
    match(ua,"(?i)windows-update-agent|microsoft-cryptoapi|microsoft bits|microsoft-delivery"),"os: Windows services",
    match(ua,"(?i)^git/|jgit|gitlab|jenkins"),"dev: git / CI",
    match(ua,"(?i)prometheus|grafana|zabbix|nagios|icinga|datadog|newrelic|elastic|filebeat|telegraf|splunk"),"infra: monitoring",
    match(ua,"(?i)curl/|wget/|powershell|libwww-perl|winhttp"),"script / command line",
    match(ua,"(?i)mozilla"),"browser",
    true(),"other")
| rex field=ua "(?<tool_version>(?i:WordPress|GuzzleHttp|Java|Apache-HttpClient|okhttp|python-requests|Python-urllib|curl|Wget|Go-http-client|Composer|pip|npm|node|PowerShell|aws-cli|Boto3|docker|git)/[\w.]+)"
| rex field=ua "(?<os>Windows NT [\d.]+|Mac OS X [\d_.]+|Android [\d.]+|iPhone OS [\d_]+|Ubuntu|Debian|CentOS|Fedora|Red Hat|Linux)"
| eval eol=case(
    match(ua,"Windows NT (5\.|6\.0|6\.1|6\.2)"),"end-of-life Windows",
    match(ua,"MSIE |Trident/"),"Internet Explorer",
    match(ua,"(?i)java/1\.[0-7]\.|python-urllib/2|python-requests/[01]\.|curl/7\.[0-4]\d\.|okhttp/[12]\."),"old client library",
    true(),null())
| where kind!="browser" OR isnotnull(eol)
| eval src_port=mvindex(src_port,0,4), dest_port=mvindex(dest_port,0,4)
| table src_ip src_bunit src_category src_port kind tool_version os eol dests dest_port dest_bunit count first last http_user_agent
| convert ctime(first) ctime(last) | sort kind src_ip
```
`server: WordPress` rows also contain the site URL and WordPress version inside the user
agent. `eol` lists old Windows and old libraries (old TLS stacks, known CVEs).

### A1.5 WordPress plugins and themes, JavaScript library versions

Plugins and themes (with the `ver=` asset version when present):
```spl
| tstats summariesonly=t count dc(Web.src_ip) as clients values(Web.src_bunit) as src_bunit
  from datamodel=Web.Web
  where (Web.uri_path="*/wp-content/plugins/*" OR Web.uri_path="*/wp-content/themes/*")
  by Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path Web.uri_query fillnull_value="-"
| rename Web.* as *
| rex field=uri_path "/wp-content/(?<kind>plugins|themes)/(?<name>[^/]+)/"
| rex field=uri_query "ver=(?<ver>[\d.]+)"
| stats sum(count) as requests max(clients) as clients values(src_bunit) as src_bunit values(ver) as versions
        by dest_ip dest_port dest_bunit site kind name
| sort dest_ip kind name
```
Compare `name` + `versions` with plugin advisories: plugins are the main way WordPress
sites get compromised.

JavaScript libraries by file name:
```spl
| tstats summariesonly=t count dc(Web.src_ip) as clients values(Web.src_bunit) as src_bunit
  from datamodel=Web.Web
  where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16) Web.uri_path="*.js"
    (Web.uri_path="*jquery*" OR Web.uri_path="*bootstrap*" OR Web.uri_path="*angular*" OR Web.uri_path="*vue*"
     OR Web.uri_path="*react*" OR Web.uri_path="*moment*" OR Web.uri_path="*lodash*" OR Web.uri_path="*ckeditor*"
     OR Web.uri_path="*tinymce*" OR Web.uri_path="*swagger-ui*" OR Web.uri_path="*handlebars*" OR Web.uri_path="*knockout*"
     OR Web.uri_path="*backbone*" OR Web.uri_path="*dojo*" OR Web.uri_path="*prototype*" OR Web.uri_path="*pdf.js*")
  by Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path
| rename Web.* as *
| rex field=uri_path "(?i)(?<lib>jquery(?:[.-]ui|[.-]migrate)?|bootstrap|angular|vue|react(?:-dom)?|moment|lodash|ckeditor|tinymce|swagger-ui|handlebars|knockout|backbone|dojo|prototype)[^/]*?[-./@]v?(?<ver>\d+\.\d+(?:\.\d+)?)"
| where isnotnull(ver)
| eval lib=lower(lib)
| eval flag=case(
    lib="jquery" AND match(ver,"^(1\.|2\.|3\.[0-4]\.)"),"jQuery older than 3.5 (XSS)",
    lib="angular" AND match(ver,"^1\."),"AngularJS 1.x (end of life)",
    lib="bootstrap" AND match(ver,"^(2\.|3\.[0-3]\.)"),"old Bootstrap (XSS)",
    lib="moment","moment.js (unmaintained)",
    true(),null())
| stats sum(count) as requests values(src_bunit) as src_bunit values(flag) as flag by dest_ip dest_port dest_bunit site lib ver
| sort dest_ip lib
```

---

## A2. Technology-specific attacks

Each query returns `finding` and `answered` (a `Server` banner was logged = the server
replied). Exact status and sizes: raw `index=stream sourcetype=stream:http` for the row.

### A2.1 Laravel and PHP

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.uri_path="*.env*" OR Web.uri_path="*/_ignition/*" OR Web.uri_path="*/telescope*" OR Web.uri_path="*/horizon*"
     OR Web.uri_path="*/storage/logs/*" OR Web.uri_path="*/storage/framework/*" OR Web.uri_path="*/_debugbar/*"
     OR Web.uri_path="*/vendor/*" OR Web.uri_path="*composer.json" OR Web.uri_path="*composer.lock" OR Web.uri_path="*/artisan"
     OR Web.uri_path="*phpinfo*" OR Web.uri_path="*/info.php" OR Web.uri_path="*.phtml" OR Web.uri_path="*.phar"
     OR Web.uri_path="*.pht" OR Web.uri_path="*.php3" OR Web.uri_path="*.php5" OR Web.uri_path="*.php7"
     OR Web.uri_path="*.php.*" OR Web.uri_path="*.php~" OR Web.uri_path="*.php/*" OR Web.uri_path="*/php-cgi*" OR Web.uri_path="*/cgi-bin/php*"
     OR Web.uri_query="*allow_url_include*" OR Web.uri_query="*auto_prepend_file*" OR Web.uri_query="*php://*"
     OR Web.uri_query="*pearcmd*" OR Web.uri_query="*invokefunction*" OR Web.uri_query="*think*app*" OR Web.uri_query="*XDEBUG_SESSION*"
     OR Web.form_data="*php://*" OR Web.form_data="*allow_url_include*")
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.http_method Web.uri_path Web.uri_query Web.server fillnull_value="-"
| rename Web.* as *
| eval u=lower(urldecode(uri_path."?".uri_query))
| eval finding=case(
    match(u,"/_ignition/(execute-solution|health-check|scripts|styles)"),"Laravel Ignition RCE probe (CVE-2021-3129)",
    match(u,"vendor/phpunit/.*eval-stdin"),"PHPUnit eval-stdin RCE (CVE-2017-9841)",
    match(u,"allow_url_include|auto_prepend_file"),"PHP-CGI argument injection (CVE-2012-1823 / CVE-2024-4577)",
    match(u,"pearcmd"),"pearcmd.php LFI to RCE",
    match(u,"invokefunction|think.app"),"ThinkPHP RCE",
    match(u,"php://(input|filter)"),"php:// wrapper (source read / code include)",
    match(u,"/\.env(\.[a-z0-9_-]+)?(\?|$)"),"Laravel .env secrets file",
    match(u,"/storage/logs/.*\.log"),"Laravel log file",
    match(u,"/storage/framework/(sessions|cache|views)"),"Laravel storage directory",
    match(u,"^/telescope"),"Laravel Telescope debug dashboard",
    match(u,"^/horizon"),"Laravel Horizon queue dashboard",
    match(u,"/_debugbar"),"Laravel Debugbar",
    match(u,"\.(jpg|jpeg|png|gif|txt|ico|css)/[^/?]*\.php"),"image executed as PHP (nginx path-info misconfiguration)",
    match(u,"\.php/[^?]*\n"),"PHP-FPM underflow probe (CVE-2019-11043)",
    match(u,"\.(phtml|phar|pht|php[3457])(\?|$)"),"alternate PHP extension (upload filter bypass)",
    match(u,"\.php(\.(bak|old|orig|save|swp|txt|jpg|png|gif)|~)(\?|$)"),"PHP source backup / double extension",
    match(u,"/vendor/.*\.(php|json|lock|md|xml|yml)|composer\.(json|lock)|/artisan(\?|$)"),"dependency / source files exposed",
    match(u,"xdebug_session"),"Xdebug remote debugging probe",
    match(u,"phpinfo|/info\.php"),"phpinfo page",
    match(u,"/(php-cgi|cgi-bin/php)"),"php-cgi binary reachable")
| where isnotnull(finding)
| eval answered=if(server!="-","yes","no")
| stats sum(count) as hits values(finding) as finding values(http_method) as methods values(answered) as answered
        values(src_port) as src_port values(server) as server values(uri_path) as sample_paths
        min(first) as first max(last) as last by src_ip src_bunit dest_ip dest_port dest_bunit site
| eval src_port=mvindex(src_port,0,4), sample_paths=mvindex(sample_paths,0,4)
| convert ctime(first) ctime(last) | sort - hits
```
A `.env` that answers gives away `APP_KEY`, database and mail passwords; with `APP_KEY` an
attacker can forge Laravel cookies and often run code. Treat an answered `.env` as an incident.

### A2.2 Tomcat, Spring, Struts, Java middleware

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.uri_path="*/manager/*" OR Web.uri_path="*/host-manager/*" OR Web.uri_path="*/examples/*" OR Web.uri_path="*..;*"
     OR Web.uri_path="*/;/*" OR Web.uri_path="*.jsp*" OR Web.uri_path="*.war" OR Web.uri_path="*.session"
     OR Web.uri_path="*/jolokia*" OR Web.uri_path="*/invoker/*" OR Web.uri_path="*/jmx-console*" OR Web.uri_path="*/web-console*"
     OR Web.uri_path="*/actuator/*" OR Web.uri_path="*/h2-console*" OR Web.uri_path="*/functionRouter*"
     OR Web.uri_path="*/WEB-INF/*" OR Web.uri_path="*/META-INF/*" OR Web.uri_path="*/druid/*" OR Web.uri_path="*/nacos/*"
     OR Web.uri_path="*/xxl-job*" OR Web.uri_path="*.action" OR Web.uri_path="*.do"
     OR Web.uri_query="*class.module*" OR Web.uri_query="*classLoader*" OR Web.form_data="*class.module*" OR Web.form_data="*classLoader*")
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.http_method Web.uri_path Web.uri_query Web.form_data Web.server fillnull_value="-"
| rename Web.* as *
| eval u=lower(urldecode(uri_path."?".uri_query."&".form_data)), p=lower(uri_path), m=upper(http_method)
| eval finding=case(
    m="PUT" AND match(p,"\.jspx?(/|%20|::\$data)?$"),"Tomcat PUT JSP upload (CVE-2017-12615)",
    m="PUT" AND match(p,"\.session$"),"Tomcat partial PUT session file (CVE-2025-24813)",
    match(p,"/manager/(text|html)/(deploy|upload|undeploy|start|stop)"),"Tomcat manager WAR deploy (code execution)",
    match(p,"\.\.;/|/;/"),"path parameter trick (..;/) to pass a reverse proxy",
    match(p,"/(manager|host-manager)/(html|text|status|jmxproxy)"),"Tomcat manager access",
    match(p,"/examples/(servlets|jsp|websocket)"),"Tomcat example apps",
    match(u,"class\.module\.classloader|classloader\.resources"),"Spring4Shell (CVE-2022-22965)",
    match(p,"/functionrouter"),"Spring Cloud Function SpEL (CVE-2022-22963)",
    match(p,"/actuator/gateway/routes"),"Spring Cloud Gateway code injection (CVE-2022-22947)",
    match(p,"/actuator/(env|heapdump|jolokia|loggers|shutdown|threaddump|mappings|configprops|httptrace|logfile)"),"Spring actuator sensitive endpoint",
    match(p,"/jolokia"),"Jolokia (JMX over HTTP)",
    match(p,"/h2-console"),"H2 database console",
    match(p,"/(invoker|jmx-console|web-console)"),"JBoss management / invoker",
    match(p,"/druid/(index|login|websession|sql)"),"Alibaba Druid monitor",
    match(p,"/nacos/"),"Nacos",
    match(p,"/xxl-job"),"XXL-Job admin",
    match(p,"/(web-inf|meta-inf)/"),"WEB-INF / META-INF read (web.xml, classes)",
    match(p,"\.(action|do)$") AND match(u,"%\{|\$\{|ognl|#_memberaccess|redirect:|action:|#context"),"Struts OGNL injection",
    match(p,"\.war$"),"WAR file download")
| where isnotnull(finding)
| eval answered=if(server!="-","yes","no")
| stats sum(count) as hits values(finding) as finding values(http_method) as methods values(answered) as answered
        values(src_port) as src_port values(server) as server values(uri_path) as sample_paths
        min(first) as first max(last) as last by src_ip src_bunit dest_ip dest_port dest_bunit site
| eval src_port=mvindex(src_port,0,4), sample_paths=mvindex(sample_paths,0,4)
| convert ctime(first) ctime(last) | sort - hits
```
`..;/` is the classic way to reach `/manager/html` when nginx or Apache in front blocks
`/manager` but Tomcat behind it normalises the path differently.

### A2.3 nginx, Apache httpd, IIS

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.uri_path="*/nginx_status*" OR Web.uri_path="*/stub_status*" OR Web.uri_path="*/server-status*" OR Web.uri_path="*/server-info*"
     OR Web.uri_path="*/fpm-status*" OR Web.uri_path="*/.ht*" OR Web.uri_path="*/cgi-bin/*" OR Web.uri_path="*/icons/*"
     OR Web.uri_path="*%2e*" OR Web.uri_path="*../*" OR Web.uri_path="*~1*" OR Web.uri_path="*::$DATA*"
     OR Web.uri_path="*.axd*" OR Web.uri_path="*/_vti_bin/*" OR Web.uri_path="*/_vti_pvt/*" OR Web.uri_path="/~*"
     OR Web.uri_path="*%0d%0a*" OR Web.uri_path="*%00*" OR Web.uri_path="*%c0%af*" OR Web.uri_path="*%c1%9c*"
     OR Web.uri_query="*unix:*" OR Web.uri_query="*%0d%0a*")
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.http_method Web.uri_path Web.uri_query Web.server fillnull_value="-"
| rename Web.* as *
| eval p=lower(uri_path), q=lower(uri_query)
| eval finding=case(
    match(p,"/(cgi-bin|icons)/.*(\.%2e|%2e%2e|%%32%65)"),"Apache 2.4.49/50 path traversal / RCE (CVE-2021-41773 / 42013)",
    match(p,"^/[a-z0-9_-]+\.\./"),"nginx alias traversal (location without trailing slash)",
    match(q,"unix:.*\|"),"Apache mod_proxy SSRF (CVE-2021-40438)",
    match(p,"%c0%af|%c1%9c|%e0%80%af"),"overlong UTF-8 traversal",
    match(p,"%0d%0a") OR match(q,"%0d%0a"),"CRLF injection (response splitting)",
    match(p,"%00"),"null byte in path",
    match(p,"\*~\d|~\d\*|~\d\."),"IIS short file name (tilde) enumeration",
    match(p,"::\$data"),"IIS ::$DATA source disclosure",
    match(p,"telerik\.web\.ui\.(webresource|dialoghandler)"),"Telerik UI deserialization (CVE-2019-18935 / 2017-9248)",
    match(p,"(trace|elmah)\.axd"),"ASP.NET trace / ELMAH error log",
    match(p,"/_vti_(bin|pvt)/"),"FrontPage / SharePoint service files",
    match(p,"/(nginx_status|stub_status|basic_status)"),"nginx status page",
    match(p,"/server-(status|info)"),"Apache server-status / server-info",
    match(p,"/fpm-status"),"PHP-FPM status page",
    match(p,"/\.ht(access|passwd|digest)"),".htaccess / .htpasswd",
    match(p,"/cgi-bin/(printenv|test-cgi|env\.cgi|php)"),"CGI test scripts",
    match(p,"^/~[a-z0-9_.-]+"),"mod_userdir user enumeration (/~user)")
| where isnotnull(finding)
| eval answered=if(server!="-","yes","no")
| stats sum(count) as hits values(finding) as finding values(http_method) as methods values(answered) as answered
        values(src_port) as src_port values(server) as server values(uri_path) as sample_paths
        min(first) as first max(last) as last by src_ip src_bunit dest_ip dest_port dest_bunit site
| eval src_port=mvindex(src_port,0,4), sample_paths=mvindex(sample_paths,0,4)
| convert ctime(first) ctime(last) | sort - hits
```

### A2.4 Node.js, Python, GraphQL and API abuse

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.uri_query="*__proto__*" OR Web.uri_query="*constructor*prototype*" OR Web.form_data="*__proto__*"
     OR Web.uri_query="*[$ne]*" OR Web.uri_query="*[$gt]*" OR Web.uri_query="*[$regex]*" OR Web.uri_query="*$where*"
     OR Web.form_data="*[$ne]*" OR Web.form_data="*[$gt]*" OR Web.form_data="*$where*"
     OR Web.uri_query="*__schema*" OR Web.form_data="*__schema*" OR Web.form_data="*IntrospectionQuery*"
     OR Web.uri_query="*eyJhbGciOiJub25l*" OR Web.form_data="*eyJhbGciOiJub25l*"
     OR Web.uri_query="*_method=*" OR Web.form_data="*_method=*"
     OR Web.form_data="*role=admin*" OR Web.form_data="*is_admin=*" OR Web.form_data="*isAdmin=*" OR Web.form_data="*is_superuser*"
     OR Web.uri_query="*__class__*" OR Web.uri_query="*__globals__*" OR Web.form_data="*__class__*" OR Web.form_data="*__import__*"
     OR Web.uri_path="*/console" OR Web.uri_path="*/__debug__/*" OR Web.uri_path="*/.npmrc" OR Web.uri_path="*/package.json"
     OR Web.uri_path="*/package-lock.json" OR Web.uri_path="*/node_modules/*" OR Web.uri_path="*/graphiql*" OR Web.uri_path="*/playground*"
     OR Web.uri_path="*/swagger.json" OR Web.uri_path="*/openapi.json" OR Web.uri_path="*/_next/image*" OR Web.uri_path="*/requirements.txt"
     OR Web.uri_path="*/settings.py" OR Web.uri_path="*/.git/config")
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.http_method Web.uri_path Web.uri_query Web.form_data Web.server fillnull_value="-"
| rename Web.* as *
| eval u=urldecode(uri_query."&".form_data), p=lower(uri_path)
| eval finding=case(
    match(u,"__proto__|constructor(\[|\.)prototype"),"prototype pollution (Node.js)",
    match(u,"\[\$(ne|gt|gte|lt|regex|in|nin|exists)\]|\$where"),"NoSQL operator injection (MongoDB)",
    match(u,"eyJhbGciOiJub25l"),"JWT with alg=none",
    match(u,"__schema|IntrospectionQuery"),"GraphQL introspection (schema dump)",
    match(u,"__class__|__globals__|__import__|__subclasses__"),"Python template / object injection",
    match(u,"(?i)(^|&)(role=admin|is_?admin=(1|true)|is_superuser=(1|true))"),"mass assignment (privilege field in request)",
    match(u,"(?i)(^|&)_method=(put|delete|patch)"),"HTTP method override",
    match(p,"/_next/image") AND match(u,"url=https?(:|%3a)//"),"Next.js image optimizer used as proxy (SSRF)",
    match(p,"/console$"),"Werkzeug / web console",
    match(p,"/__debug__/"),"Django debug toolbar",
    match(p,"/(graphiql|playground)"),"GraphQL IDE exposed",
    match(p,"/(swagger|openapi)\.json"),"API description file",
    match(p,"/(\.npmrc|package(-lock)?\.json|node_modules/|requirements\.txt|settings\.py|\.git/config)"),"source / dependency files exposed")
| where isnotnull(finding)
| eval answered=if(server!="-","yes","no")
| stats sum(count) as hits values(finding) as finding values(http_method) as methods values(answered) as answered
        values(src_port) as src_port values(uri_path) as sample_paths min(first) as first max(last) as last
        by src_ip src_bunit dest_ip dest_port dest_bunit site
| eval src_port=mvindex(src_port,0,4), sample_paths=mvindex(sample_paths,0,4)
| convert ctime(first) ctime(last) | sort - hits
```

### A2.5 Unusual HTTP methods

```spl
| tstats summariesonly=t count dc(Web.uri_path) as paths values(Web.src_port) as src_port values(Web.server) as server
    min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where Web.http_method!=GET Web.http_method!=POST Web.http_method!=HEAD
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.http_method fillnull_value="-"
| rename Web.* as *
| eval m=upper(http_method)
| eval meaning=case(
    m="PUT" OR m="DELETE" OR m="PATCH","write method (normal for REST APIs, not for plain sites)",
    m="OPTIONS","method discovery (normal for CORS, else recon)",
    m="TRACE" OR m="TRACK","cross-site tracing test",
    m="CONNECT","proxy tunnel request (open proxy test)",
    m="DEBUG","ASP.NET remote debug probe",
    match(m,"^(PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK|SEARCH)$"),"WebDAV",
    true(),"non-standard method (fuzzing, or another protocol on a web port)")
| eval src_port=mvindex(src_port,0,4)
| convert ctime(first) ctime(last) | sort - count
```
A non-standard method that still got a banner back shows a server that accepts anything.

---

## A3. Creative hunts

### A3.1 Blind SQL injection confirmed by response time

The payload asks the database to sleep N seconds; if the request then really took N
seconds, the injection works.
```spl
| tstats summariesonly=t count max(Web.duration) as max_dur values(Web.src_port) as src_port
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
| stats sum(count) as tries values(verdict) as verdict max(took_sec) as max_took_sec values(asked_sec) as asked_sec
        values(src_port) as src_port min(first) as first max(last) as last
        by src_ip src_bunit dest_ip dest_port dest_bunit site uri_path
| eval src_port=mvindex(src_port,0,4)
| convert ctime(first) ctime(last) | sort - verdict - tries
```
`duration/1000` assumes milliseconds. Look at one event first: if `duration` is in
microseconds use `/1000000`, if already seconds remove the division.

### A3.2 Upload followed by execution (webshell drop)

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port
  from datamodel=Web.Web
  where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
    ((Web.http_method=POST Web.http_content_type="multipart/form-data*") OR Web.http_method=PUT
     OR (Web.http_method=GET (Web.uri_path="*/upload*" OR Web.uri_path="*/files/*" OR Web.uri_path="*/media/*"
         OR Web.uri_path="*/storage/*" OR Web.uri_path="*/images/*" OR Web.uri_path="*/img/*" OR Web.uri_path="*/tmp/*"
         OR Web.uri_path="*/attachments/*" OR Web.uri_path="*/userfiles/*" OR Web.uri_path="*/assets/*")))
  by _time span=1m Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.http_method Web.uri_path
| rename Web.* as *
| eval is_upload=if(http_method!="GET",1,0)
| eval is_exec=if(http_method="GET" AND match(lower(uri_path),"\.(php\d?|phtml|phar|pht|jspx?|aspx?|ashx|cgi|pl|py|sh|war)$"),1,0)
| where is_upload=1 OR is_exec=1
| stats min(eval(if(is_upload=1,_time,null()))) as upload_time max(eval(if(is_exec=1,_time,null()))) as exec_time
        values(eval(if(is_upload=1,uri_path,null()))) as uploaded_to values(eval(if(is_exec=1,uri_path,null()))) as executed
        values(src_port) as src_port by src_ip src_bunit dest_ip dest_port dest_bunit site
| where exec_time>=upload_time AND exec_time-upload_time<=3600
| eval minutes_between=round((exec_time-upload_time)/60), src_port=mvindex(src_port,0,4)
| convert ctime(upload_time) ctime(exec_time) | sort minutes_between
```
A script inside an upload / media folder, requested by the same client shortly after it
uploaded something, is how a webshell is planted. If `http_content_type` in your model is
the response type, drop that condition and keep `Web.http_method=POST`.

### A3.3 ID enumeration (IDOR, scraping)

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port
  from datamodel=Web.Web
  where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path
| rename Web.* as *
| rex field=uri_path "^(?<base>.*/)(?<id>\d{1,12})(?<tail>/[^/]*)?$"
| where isnotnull(id)
| stats dc(id) as ids min(id) as lowest max(id) as highest sum(count) as requests values(src_port) as src_port
        by src_ip src_bunit dest_ip dest_port dest_bunit site base tail
| where ids>=100
| eval walk_pct=round(ids*100/(highest-lowest+1)), src_port=mvindex(src_port,0,4)
| sort - ids
```
`walk_pct` near 100 = the client walked the IDs one by one (`/api/users/1`, `/2`, `/3`...).
Run on a few hours; the first step returns every path with a number in it.

### A3.4 Host header anomalies (vhost brute force, routing bypass)

```spl
| tstats summariesonly=t count dc(Web.uri_path) as paths values(Web.src_port) as src_port values(Web.server) as server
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
    if(h="-","no Host header (HTTP/1.0 tool)",null()),
    if(match(h,"[^a-z0-9.\-\[\]:_]"),"unexpected characters in Host header (injection test)",null()))
| where isnotnull(why)
| stats sum(count) as requests values(why) as why values(site) as hosts_sent values(src_port) as src_port
        values(server) as server by src_ip src_bunit dest_ip dest_port dest_bunit
| eval hosts_sent=mvindex(hosts_sent,0,9), src_port=mvindex(src_port,0,4)
| sort - requests
```
An internal name that got an answer means a hidden vhost (admin, staging) is reachable
from outside by anyone who guesses its name.

### A3.5 Server-side request forgery that worked (server calls metadata or internal admin APIs)

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port values(Web.http_user_agent) as ua
    values(Web.uri_path) as paths min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.dest_ip=169.254.169.254 OR Web.site="169.254.169.254*" OR Web.site="metadata.google.internal*" OR Web.site="100.100.100.200*"
     OR Web.uri_path="/latest/meta-data*" OR Web.uri_path="/latest/user-data*" OR Web.uri_path="/computeMetadata/*"
     OR Web.uri_path="/metadata/instance*" OR Web.uri_path="/metadata/identity*"
     OR ([| tstats summariesonly=t count from datamodel=Web.Web
            where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
            by Web.dest_ip | rename Web.dest_ip as Web.src_ip | fields Web.src_ip]
         (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
         (Web.uri_path="/actuator*" OR Web.uri_path="/_cat/*" OR Web.uri_path="/_cluster/*" OR Web.uri_path="/v1/kv/*"
          OR Web.uri_path="/v1/agent/*" OR Web.uri_path="*/containers/json*" OR Web.uri_path="/api/v1/namespaces*"
          OR Web.uri_path="/server-status*" OR Web.uri_path="/manager/*" OR Web.uri_path="/solr/admin/*" OR Web.uri_path="/jolokia*")))
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site
| rename Web.* as *
| eval src_port=mvindex(src_port,0,4), paths=mvindex(paths,0,5)
| convert ctime(first) ctime(last) | sort - count
```
A web server asking the cloud metadata address, or another server's actuator / Consul /
Docker API, is usually an attacker driving it through an SSRF bug.

### A3.6 Source port anomalies (crafted traffic)

```spl
| tstats summariesonly=t count dc(Web.src_port) as distinct_src_ports min(Web.src_port) as min_port max(Web.src_port) as max_port
    dc(Web.dest_ip) as servers values(Web.dest_port) as dest_port values(Web.dest_bunit) as dest_bunit
    dc(Web.uri_path) as paths values(Web.http_user_agent) as ua
  from datamodel=Web.Web
  by Web.src_ip Web.src_bunit
| rename Web.* as *
| where count>=200
| eval ports_per_100_requests=round(distinct_src_ports*100/count,1)
| eval why=case(
    distinct_src_ports<=3,"same source port for everything (raw-socket scanner, replay)",
    max_port<1024,"only privileged source ports",
    max_port-min_port<200 AND distinct_src_ports>20,"source ports in a tiny range (custom tool)",
    ports_per_100_requests<2,"very few connections for many requests (pipelining tool or tunnel)")
| where isnotnull(why)
| eval dest_port=mvindex(dest_port,0,4), ua=mvindex(ua,0,2)
| sort - count
```

### A3.7 Business unit traffic map and new paths between units

```spl
| tstats summariesonly=t count dc(Web.src_ip) as clients dc(Web.dest_ip) as servers dc(Web.site) as sites
    values(Web.dest_port) as dest_port
  from datamodel=Web.Web
  where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by Web.src_bunit Web.dest_bunit fillnull_value="-"
| rename Web.* as *
| sort - count
```
First-seen client to server pairs across units (run daily, seed once over 30 days):
```spl
| tstats summariesonly=t min(_time) as first_seen max(_time) as last_seen count values(Web.src_port) as src_port
  from datamodel=Web.Web
  where earliest=-1d@d latest=@d
    (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit fillnull_value="-"
| rename Web.* as *
| where src_bunit!=dest_bunit
| eval src_port=mvindex(src_port,0,4)
| inputlookup append=t web_bunit_pairs.csv
| stats min(first_seen) as first_seen max(last_seen) as last_seen sum(count) as count values(src_port) as src_port
        by src_ip src_bunit dest_ip dest_port dest_bunit
| outputlookup web_bunit_pairs.csv
| where first_seen>=relative_time(now(),"-1d@d")
| convert ctime(first_seen) ctime(last_seen) | sort - count
```
A workstation that suddenly talks to another unit's servers for the first time is a
cheap and strong lateral movement signal.

### A3.8 New web listeners (first time an internal IP:port answers as a web server)

```spl
| tstats summariesonly=t min(_time) as first_seen max(_time) as last_seen dc(Web.src_ip) as clients
    values(Web.src_bunit) as src_bunit values(Web.server) as server values(Web.site) as sites
  from datamodel=Web.Web
  where earliest=-1d@d latest=@d (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by Web.dest_ip Web.dest_port Web.dest_bunit fillnull_value="-"
| rename Web.* as *
| inputlookup append=t web_listeners.csv
| stats min(first_seen) as first_seen max(last_seen) as last_seen max(clients) as clients values(src_bunit) as src_bunit
        values(server) as server values(sites) as sites by dest_ip dest_port dest_bunit
| outputlookup web_listeners.csv
| where first_seen>=relative_time(now(),"-1d@d")
| convert ctime(first_seen) ctime(last_seen)
```
New listeners on workstations (python `http.server`, a tunnel, a C2 redirector) and
forgotten test servers both show up here.

### A3.9 Web cache deception and open-proxy probing

Private pages requested with a static-file ending (the cache then stores them for anyone):
```spl
| tstats summariesonly=t count values(Web.src_port) as src_port
  from datamodel=Web.Web
  where (Web.uri_path="*.css" OR Web.uri_path="*.js" OR Web.uri_path="*.png" OR Web.uri_path="*.jpg" OR Web.uri_path="*.ico" OR Web.uri_path="*.svg")
    (Web.uri_path="*.php/*" OR Web.uri_path="*.aspx/*" OR Web.uri_path="*.jsp/*" OR Web.uri_path="*.do/*"
     OR Web.uri_path="*/account/*" OR Web.uri_path="*/profile/*" OR Web.uri_path="*/settings/*" OR Web.uri_path="*/dashboard/*"
     OR Web.uri_path="*/api/*" OR Web.uri_path="*/user/*" OR Web.uri_path="*/me/*")
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path
| rename Web.* as *
| where match(lower(uri_path),"\.(php|aspx|jsp|do)/[^/]+\.(css|js|png|jpg|ico|svg)$") OR match(lower(uri_path),"/(account|profile|settings|dashboard|me)/[^/]*\.(css|js|png|jpg|ico|svg)$")
| eval src_port=mvindex(src_port,0,4) | sort - count
```
Your web servers tested as open proxies:
```spl
| tstats summariesonly=t count values(Web.src_port) as src_port values(Web.server) as server values(Web.uri_path) as targets
  from datamodel=Web.Web
  where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
    (Web.http_method=CONNECT OR Web.uri_path="http://*" OR Web.uri_path="https://*")
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.http_method fillnull_value="-"
| rename Web.* as *
| eval targets=mvindex(targets,0,4), src_port=mvindex(src_port,0,4) | sort - count
```

---

# Part B - Network_Resolution.DNS

Fields used (your model): `DNS.src DNS.src_bunit DNS.src_port DNS.dest DNS.query DNS.name
DNS.hostname DNS.host_type DNS.host_addr DNS.bytes_in DNS.bytes_out`.

## B0. Check

```spl
| tstats summariesonly=t count dc(DNS.src) as clients dc(DNS.query) as names
    from datamodel=Network_Resolution.DNS by DNS.host_type DNS.dest fillnull_value="-"
| sort - count
```
```spl
| datamodel Network_Resolution DNS search | head 20000
| fieldsummary maxvals=5 | search field="DNS.*" | table field count distinct_count values
```
The queries below read `host_type` as the record type (A, AAAA, CNAME, TXT, SRV, PTR),
`host_addr` as answer addresses and `hostname` as answer host names (CNAME / MX / SRV /
PTR targets). If the second query shows otherwise, swap the field.

## B1. Technology discovery from DNS

### B1.1 Operating systems, devices, security and remote-access tools per host

Every OS and appliance asks for its own update, time and connectivity-check names.
```spl
| tstats summariesonly=t count min(_time) as first max(_time) as last values(DNS.src_port) as src_port values(DNS.dest) as dest
  from datamodel=Network_Resolution.DNS
  where (DNS.query="*.pool.ntp.org" OR DNS.query="*.ubuntu.com" OR DNS.query="*.debian.org" OR DNS.query="*.centos.org"
     OR DNS.query="*.redhat.com" OR DNS.query="*.rockylinux.org" OR DNS.query="*.almalinux.org" OR DNS.query="*.fedoraproject.org"
     OR DNS.query="*.alpinelinux.org" OR DNS.query="*.opensuse.org" OR DNS.query="*.archlinux.org" OR DNS.query="*.freebsd.org"
     OR DNS.query="*.openwrt.org" OR DNS.query="api.snapcraft.io" OR DNS.query="*.proxmox.com" OR DNS.query="*.vmware.com"
     OR DNS.query="*.windowsupdate.com" OR DNS.query="*.msftconnecttest.com" OR DNS.query="*.msftncsi.com" OR DNS.query="time.windows.com"
     OR DNS.query="*.data.microsoft.com" OR DNS.query="captive.apple.com" OR DNS.query="mesu.apple.com" OR DNS.query="gdmf.apple.com"
     OR DNS.query="connectivitycheck.gstatic.com" OR DNS.query="connectivitycheck.android.com" OR DNS.query="detectportal.firefox.com"
     OR DNS.query="*.mikrotik.com" OR DNS.query="*.fortiguard.net" OR DNS.query="*.fortinet.net" OR DNS.query="*.paloaltonetworks.com"
     OR DNS.query="*.hik-connect.com" OR DNS.query="*.hikvision.com" OR DNS.query="*.ezvizlife.com" OR DNS.query="*.easy4ip.com"
     OR DNS.query="*.tplinkcloud.com" OR DNS.query="*.ubnt.com" OR DNS.query="*.ui.com" OR DNS.query="*.meraki.com"
     OR DNS.query="*.synology.com" OR DNS.query="*.quickconnect.to" OR DNS.query="*.qnap.com" OR DNS.query="*.myqnapcloud.com"
     OR DNS.query="*.kaspersky.com" OR DNS.query="*.kaspersky-labs.com" OR DNS.query="*.eset.com" OR DNS.query="*.sophos.com"
     OR DNS.query="*.crowdstrike.com" OR DNS.query="*.sentinelone.net" OR DNS.query="*.trendmicro.com" OR DNS.query="*.bitdefender.net"
     OR DNS.query="*.symantec.com" OR DNS.query="*.mcafee.com" OR DNS.query="*.avast.com"
     OR DNS.query="*.teamviewer.com" OR DNS.query="*.anydesk.com" OR DNS.query="*.screenconnect.com" OR DNS.query="*.splashtop.com"
     OR DNS.query="*.rustdesk.com" OR DNS.query="*.logmein.com" OR DNS.query="*.atera.com" OR DNS.query="*.ammyy.com")
  by DNS.src DNS.src_bunit DNS.query fillnull_value="-"
| rename DNS.* as *
| eval q=lower(query)
| rex field=q "^\d\.(?<ntp_vendor>[a-z0-9-]+)\.pool\.ntp\.org$"
| eval tech=case(
    isnotnull(ntp_vendor),"OS (ntp pool): ".ntp_vendor,
    match(q,"ubuntu\.com$|snapcraft\.io$"),"OS: Ubuntu",
    match(q,"debian\.org$"),"OS: Debian",
    match(q,"centos\.org$"),"OS: CentOS",
    match(q,"redhat\.com$"),"OS: RHEL",
    match(q,"(rockylinux|almalinux)\.org$"),"OS: Rocky / Alma",
    match(q,"fedoraproject\.org$"),"OS: Fedora / EPEL",
    match(q,"alpinelinux\.org$"),"OS: Alpine (containers)",
    match(q,"opensuse\.org$"),"OS: openSUSE",
    match(q,"archlinux\.org$"),"OS: Arch",
    match(q,"freebsd\.org$"),"OS: FreeBSD",
    match(q,"openwrt\.org$"),"OS: OpenWrt",
    match(q,"proxmox\.com$"),"Hypervisor: Proxmox",
    match(q,"vmware\.com$"),"Hypervisor: VMware",
    match(q,"windowsupdate\.com$|msftconnecttest\.com$|msftncsi\.com$|time\.windows\.com$|data\.microsoft\.com$"),"OS: Windows",
    match(q,"apple\.com$"),"OS: Apple",
    match(q,"connectivitycheck\.(gstatic|android)\.com$"),"OS: Android / ChromeOS",
    match(q,"detectportal\.firefox\.com$"),"Browser: Firefox",
    match(q,"mikrotik\.com$"),"Network: MikroTik RouterOS",
    match(q,"forti(guard|net)\.net$"),"Network: Fortinet",
    match(q,"paloaltonetworks\.com$"),"Network: Palo Alto",
    match(q,"(ubnt|ui)\.com$"),"Network: Ubiquiti",
    match(q,"meraki\.com$"),"Network: Meraki",
    match(q,"tplinkcloud\.com$"),"Network: TP-Link",
    match(q,"(hik-connect|hikvision|ezvizlife)\.com$"),"Camera: Hikvision",
    match(q,"easy4ip\.com$"),"Camera: Dahua",
    match(q,"synology\.com$|quickconnect\.to$"),"NAS: Synology",
    match(q,"qnap\.com$|myqnapcloud\.com$"),"NAS: QNAP",
    match(q,"kaspersky|eset\.com$|sophos\.com$|crowdstrike\.com$|sentinelone\.net$|trendmicro\.com$|bitdefender\.net$|symantec\.com$|mcafee\.com$|avast\.com$"),"Security agent: ".replace(q,"^.*?([a-z0-9-]+)\.[a-z]+$","\1"),
    match(q,"teamviewer|anydesk|screenconnect|splashtop|rustdesk|logmein|atera|ammyy"),"REMOTE ACCESS TOOL: ".replace(q,"^.*?([a-z0-9-]+)\.[a-z]+$","\1"))
| where isnotnull(tech)
| stats sum(count) as queries min(first) as first max(last) as last values(src_port) as src_port values(dest) as dest
        by src src_bunit tech
| eval src_port=mvindex(src_port,0,4)
| convert ctime(first) ctime(last) | sort src tech
```
Per-IP OS and device inventory without an agent. `REMOTE ACCESS TOOL` rows on servers or
on hosts where IT did not install it are worth an immediate question. Cameras, NAS and
routers calling vendor clouds usually mean a remote-access path around your firewall.

### B1.2 Server software and development stack (phone-home and package domains)

```spl
| tstats summariesonly=t count min(_time) as first max(_time) as last values(DNS.src_port) as src_port values(DNS.dest) as dest
  from datamodel=Network_Resolution.DNS
  where (DNS.query="api.wordpress.org" OR DNS.query="downloads.wordpress.org" OR DNS.query="updates.drupal.org" OR DNS.query="update.joomla.org"
     OR DNS.query="updates.jenkins.io" OR DNS.query="get.jenkins.io" OR DNS.query="version.gitlab.com" OR DNS.query="packages.gitlab.com"
     OR DNS.query="stats.grafana.org" OR DNS.query="*.grafana.com" OR DNS.query="*.elastic.co" OR DNS.query="*.hashicorp.com"
     OR DNS.query="registry.terraform.io" OR DNS.query="*.flareapp.io" OR DNS.query="flareapp.io" OR DNS.query="*.packagist.org" OR DNS.query="packagist.org"
     OR DNS.query="getcomposer.org" OR DNS.query="pecl.php.net" OR DNS.query="pear.php.net" OR DNS.query="*.launchpadcontent.net"
     OR DNS.query="*.sentry.io" OR DNS.query="*.newrelic.com" OR DNS.query="*.nr-data.net" OR DNS.query="*.datadoghq.com" OR DNS.query="*.bugsnag.com"
     OR DNS.query="quickdraw.splunk.com" OR DNS.query="nginx.org" OR DNS.query="*.nginx.com" OR DNS.query="*.apache.org"
     OR DNS.query="repo.zabbix.com" OR DNS.query="repo.mysql.com" OR DNS.query="*.mariadb.org" OR DNS.query="*.mariadb.com" OR DNS.query="repo.percona.com"
     OR DNS.query="*.postgresql.org" OR DNS.query="repo.mongodb.org" OR DNS.query="*.mongodb.net" OR DNS.query="packages.redis.io"
     OR DNS.query="*.docker.com" OR DNS.query="*.docker.io" OR DNS.query="*.k8s.io" OR DNS.query="k8s.gcr.io" OR DNS.query="ghcr.io" OR DNS.query="quay.io"
     OR DNS.query="get.helm.sh" OR DNS.query="*.nodesource.com" OR DNS.query="nodejs.org" OR DNS.query="packages.microsoft.com"
     OR DNS.query="*.letsencrypt.org" OR DNS.query="registry.npmjs.org" OR DNS.query="registry.yarnpkg.com" OR DNS.query="pypi.org"
     OR DNS.query="files.pythonhosted.org" OR DNS.query="rubygems.org" OR DNS.query="*.maven.org" OR DNS.query="repo.maven.apache.org"
     OR DNS.query="*.gradle.org" OR DNS.query="api.nuget.org" OR DNS.query="*.crates.io" OR DNS.query="crates.io"
     OR DNS.query="proxy.golang.org" OR DNS.query="sum.golang.org" OR DNS.query="*.visualstudio.com" OR DNS.query="plugins.jetbrains.com")
  by DNS.src DNS.src_bunit DNS.query fillnull_value="-"
| rename DNS.* as *
| eval q=lower(query)
| eval tech=case(
    match(q,"wordpress\.org$"),"CMS: WordPress",
    match(q,"drupal\.org$"),"CMS: Drupal",
    match(q,"joomla\.org$"),"CMS: Joomla",
    match(q,"flareapp\.io$"),"Framework: Laravel (Flare / Ignition)",
    match(q,"packagist\.org$|getcomposer\.org$"),"PHP: Composer",
    match(q,"(pecl|pear)\.php\.net$"),"PHP: PECL / PEAR extensions",
    match(q,"launchpadcontent\.net$"),"Ubuntu PPA (often PHP / nginx builds)",
    match(q,"nginx\.(org|com)$"),"Web server: nginx repository",
    match(q,"apache\.org$"),"Apache project download (httpd, Tomcat, Kafka, Maven...)",
    match(q,"jenkins\.io$"),"CI: Jenkins",
    match(q,"gitlab\.com$"),"GitLab server / runner",
    match(q,"grafana\.(org|com)$"),"Monitoring: Grafana",
    match(q,"elastic\.co$"),"Elastic stack",
    match(q,"hashicorp\.com$|terraform\.io$"),"HashiCorp (Terraform / Vault / Consul)",
    match(q,"sentry\.io$"),"App error reporting: Sentry SDK",
    match(q,"newrelic\.com$|nr-data\.net$"),"APM: New Relic",
    match(q,"datadoghq\.com$"),"APM: Datadog",
    match(q,"bugsnag\.com$"),"App error reporting: Bugsnag",
    match(q,"splunk\.com$"),"Splunk",
    match(q,"zabbix\.com$"),"Monitoring: Zabbix",
    match(q,"mysql\.com$|mariadb\.(org|com)$|percona\.com$"),"Database: MySQL / MariaDB",
    match(q,"postgresql\.org$"),"Database: PostgreSQL",
    match(q,"mongodb\.(org|net)$"),"Database: MongoDB",
    match(q,"redis\.io$"),"Database: Redis",
    match(q,"docker\.(com|io)$|ghcr\.io$|quay\.io$"),"Containers: Docker / registries",
    match(q,"k8s\.io$|k8s\.gcr\.io$|helm\.sh$"),"Containers: Kubernetes",
    match(q,"nodesource\.com$|nodejs\.org$|npmjs\.org$|yarnpkg\.com$"),"Runtime: Node.js",
    match(q,"pypi\.org$|pythonhosted\.org$"),"Runtime: Python",
    match(q,"rubygems\.org$"),"Runtime: Ruby",
    match(q,"maven\.org$|maven\.apache\.org$|gradle\.org$"),"Runtime: Java build",
    match(q,"nuget\.org$|packages\.microsoft\.com$"),"Runtime: .NET",
    match(q,"crates\.io$"),"Runtime: Rust",
    match(q,"golang\.org$"),"Runtime: Go",
    match(q,"letsencrypt\.org$"),"TLS: ACME / certbot",
    match(q,"visualstudio\.com$|jetbrains\.com$"),"Developer IDE")
| where isnotnull(tech)
| stats sum(count) as queries min(first) as first max(last) as last values(query) as names values(src_port) as src_port
        by src src_bunit tech
| eval src_port=mvindex(src_port,0,4), names=mvindex(names,0,4)
| convert ctime(first) ctime(last) | sort src tech
```
A server that asks for `api.wordpress.org` runs WordPress; `flareapp.io` + `packagist.org`
= a Laravel app; `updates.jenkins.io` = a Jenkins controller. This finds software that is
not exposed over plain HTTP and therefore invisible in the Web model.

### B1.3 Internal services by name label (gives the server IPs too)

```spl
| tstats summariesonly=t count dc(DNS.src) as clients values(DNS.src_bunit) as src_bunit values(DNS.host_addr) as host_addr
  from datamodel=Network_Resolution.DNS
  where (DNS.query="gitlab*" OR DNS.query="git.*" OR DNS.query="jenkins*" OR DNS.query="ci.*" OR DNS.query="grafana*"
     OR DNS.query="kibana*" OR DNS.query="elastic*" OR DNS.query="prometheus*" OR DNS.query="zabbix*" OR DNS.query="nagios*"
     OR DNS.query="vault*" OR DNS.query="consul*" OR DNS.query="nexus*" OR DNS.query="artifactory*" OR DNS.query="harbor*"
     OR DNS.query="registry*" OR DNS.query="sonar*" OR DNS.query="jira*" OR DNS.query="confluence*" OR DNS.query="wiki*"
     OR DNS.query="redmine*" OR DNS.query="minio*" OR DNS.query="s3.*" OR DNS.query="k8s*" OR DNS.query="kube*" OR DNS.query="rancher*"
     OR DNS.query="argocd*" OR DNS.query="docker*" OR DNS.query="portainer*" OR DNS.query="phpmyadmin*" OR DNS.query="pma.*"
     OR DNS.query="adminer*" OR DNS.query="pgadmin*" OR DNS.query="mysql*" OR DNS.query="postgres*" OR DNS.query="mongo*"
     OR DNS.query="redis*" OR DNS.query="rabbit*" OR DNS.query="kafka*" OR DNS.query="tomcat*" OR DNS.query="nginx*"
     OR DNS.query="apache*" OR DNS.query="php*" OR DNS.query="laravel*" OR DNS.query="wordpress*" OR DNS.query="wp.*"
     OR DNS.query="mail.*" OR DNS.query="webmail*" OR DNS.query="owa.*" OR DNS.query="exchange*" OR DNS.query="vpn*"
     OR DNS.query="cpanel*" OR DNS.query="plesk*" OR DNS.query="webmin*" OR DNS.query="admin*" OR DNS.query="panel*"
     OR DNS.query="staging*" OR DNS.query="stage.*" OR DNS.query="dev.*" OR DNS.query="test.*" OR DNS.query="uat.*" OR DNS.query="beta.*"
     OR DNS.query="api.*" OR DNS.query="sso.*" OR DNS.query="keycloak*" OR DNS.query="ldap*" OR DNS.query="matrix*" OR DNS.query="element*"
     OR DNS.query="splunk*" OR DNS.query="backup*" OR DNS.query="veeam*" OR DNS.query="vcenter*" OR DNS.query="esxi*" OR DNS.query="proxmox*")
  by DNS.query
| rename DNS.* as *
| eval ips=mvfilter(match(host_addr,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"))
| where isnotnull(ips)
| rex field=query "^(?<label>[a-z0-9]+)"
| table label query ips clients src_bunit count | sort label
```
Only names that resolve to internal addresses are kept: the result is a map "service name
-> server IP -> which units use it". `staging`, `dev`, `test`, `admin` names are the ones
attackers look for first.

### B1.4 Service-discovery names (what protocols and platforms hosts look for)

```spl
| tstats summariesonly=t count dc(DNS.src) as clients values(DNS.src_bunit) as src_bunit values(DNS.hostname) as targets
  from datamodel=Network_Resolution.DNS
  where (DNS.query="_*" OR DNS.query="autodiscover.*" OR DNS.query="lyncdiscover.*" OR DNS.query="wpad*" OR DNS.query="isatap*"
     OR DNS.query="*.svc.cluster.local" OR DNS.query="*.consul" OR DNS.query="*.docker.internal" OR DNS.query="kubernetes.default*")
  by DNS.query
| rename DNS.* as *
| eval q=lower(query)
| eval service=case(
    match(q,"^_ldap\._tcp\.(dc\._msdcs|gc\._msdcs|pdc\._msdcs)|^_kerberos\.|^_gc\._tcp|^_kpasswd"),"Active Directory",
    match(q,"^_vlmcs\._tcp"),"Windows KMS activation",
    match(q,"^(_autodiscover\._tcp|autodiscover\.)"),"Exchange / Microsoft 365 autodiscover",
    match(q,"^(_sip|_sipfederationtls|lyncdiscover)"),"SIP / Skype for Business",
    match(q,"^_matrix(-fed)?\._tcp"),"Matrix federation",
    match(q,"^_xmpp-(client|server)\._tcp"),"XMPP",
    match(q,"^_mongodb\._tcp"),"MongoDB (SRV connection string)",
    match(q,"^_etcd-(server|client)"),"etcd",
    match(q,"^_(imaps?|submission|pop3s?|caldavs?|carddavs?)\._tcp"),"mail / groupware client setup",
    match(q,"^_acme-challenge\."),"ACME DNS validation",
    match(q,"^_dmarc\.|\._domainkey\."),"mail authentication (DMARC / DKIM)",
    match(q,"^_minecraft\._tcp"),"Minecraft",
    match(q,"^_(http|https|ipp|ipps|printer|airplay|raop|googlecast|smb|afpovertcp|ssh|workstation)\._tcp"),"service browsing (printers, casting, shares)",
    match(q,"^wpad"),"WPAD proxy auto-discovery (hijack risk)",
    match(q,"^isatap"),"ISATAP",
    match(q,"svc\.cluster\.local$|^kubernetes\.default"),"Kubernetes service names",
    match(q,"\.consul$"),"Consul service names",
    match(q,"docker\.internal$"),"Docker Desktop",
    true(),"other SRV / underscore name")
| stats sum(count) as queries max(clients) as clients values(src_bunit) as src_bunit values(query) as names
        values(targets) as targets by service
| eval names=mvindex(names,0,5), targets=mvindex(targets,0,5) | sort - queries
```
`targets` (SRV answers) names the real servers: domain controllers, the Matrix server,
MongoDB members. Kubernetes / Consul / Docker names that reach your normal resolvers mean
containers leak internal names.

### B1.5 Where your names are hosted (CNAME targets) and dangling CNAMEs

```spl
| tstats summariesonly=t count dc(DNS.src) as clients values(DNS.src_bunit) as src_bunit values(DNS.host_addr) as host_addr
  from datamodel=Network_Resolution.DNS
  where DNS.hostname=*
  by DNS.query DNS.hostname
| rename DNS.* as *
| eval t=lower(hostname)
| eval provider=case(
    match(t,"cloudfront\.net$"),"AWS CloudFront",
    match(t,"s3[.-].*amazonaws\.com$|s3\.amazonaws\.com$"),"AWS S3",
    match(t,"elb\.amazonaws\.com$|elasticbeanstalk\.com$"),"AWS ELB / Beanstalk",
    match(t,"azurewebsites\.net$|cloudapp\.(net|azure\.com)$|trafficmanager\.net$|azureedge\.net$|azurefd\.net$|blob\.core\.windows\.net$"),"Azure",
    match(t,"googlehosted\.com$|appspot\.com$|web\.app$|firebaseapp\.com$|run\.app$"),"Google Cloud / Firebase",
    match(t,"cdn\.cloudflare\.net$|pages\.dev$|workers\.dev$"),"Cloudflare",
    match(t,"fastly\.net$"),"Fastly",
    match(t,"akamai(edge|zed)?\.net$|edgekey\.net$|edgesuite\.net$"),"Akamai",
    match(t,"arvancdn\.(ir|com)$|arvancloud"),"ArvanCloud",
    match(t,"incapdns\.net$|impervadns\.net$"),"Imperva",
    match(t,"sucuri\.net$"),"Sucuri",
    match(t,"github\.io$"),"GitHub Pages",
    match(t,"gitlab\.io$"),"GitLab Pages",
    match(t,"herokuapp\.com$|herokudns\.com$"),"Heroku",
    match(t,"netlify\.(app|com)$"),"Netlify",
    match(t,"vercel(-dns)?\.(app|com)$"),"Vercel",
    match(t,"onrender\.com$|fly\.dev$|railway\.app$"),"PaaS (Render / Fly / Railway)",
    match(t,"wpengine\.com$|kinsta\.cloud$|wordpress\.com$|pantheonsite\.io$"),"managed WordPress / Drupal",
    match(t,"myshopify\.com$"),"Shopify",
    match(t,"squarespace\.com$|wixdns\.net$|webflow\.(io|com)$|ghost\.io$"),"site builder",
    match(t,"zendesk\.com$|freshdesk\.com$|helpscoutdocs\.com$|statuspage\.io$|readme\.io$|hubspot\.net$|unbouncepages\.com$"),"SaaS help desk / marketing / status page",
    match(t,"outlook\.com$|office\.com$|lync\.com$"),"Microsoft 365",
    true(),null())
| where isnotnull(provider)
| eval dangling=if(isnull(host_addr),"NO ADDRESS RETURNED","-")
| stats sum(count) as queries max(clients) as clients values(src_bunit) as src_bunit values(dangling) as dangling
        by provider query hostname
| sort provider query
```
Filter `query` to your own domains (add `DNS.query="*.yourdomain.tld"` in `where`).
A name of yours that points to a third-party platform and returns **no address** is a
subdomain-takeover candidate: anyone can register that platform name and serve content
under your domain. Confirm with the raw events (`reply_code{}` = NXDOMAIN).

## B2. Security hunts

### B2.1 DNS rebinding and split-horizon leaks (outside name answers with an inside address)

```spl
| tstats summariesonly=t count dc(DNS.src) as clients values(DNS.src) as src values(DNS.src_bunit) as src_bunit
    values(DNS.dest) as dest min(_time) as first max(_time) as last
  from datamodel=Network_Resolution.DNS
  where (DNS.host_addr=10.0.0.0/8 OR DNS.host_addr=172.16.0.0/12 OR DNS.host_addr=192.168.0.0/16
     OR DNS.host_addr=127.0.0.0/8 OR DNS.host_addr=169.254.0.0/16 OR DNS.host_addr="0.0.0.0")
  by DNS.query DNS.host_addr
| rename DNS.* as *
| search NOT query IN ("*.yourdomain.tld","*.local","*.lan","*.internal","*.in-addr.arpa","localhost*")
| eval kind=case(
    host_addr="0.0.0.0" OR match(host_addr,"^127\."),"sinkholed / blocked name (a host keeps asking for it)",
    match(host_addr,"^169\.254\."),"answer points to link-local / cloud metadata",
    true(),"public name answers with a private address (rebinding, or a vendor's internal record)")
| eval src=mvindex(src,0,9)
| convert ctime(first) ctime(last) | sort kind - count
```
Put your own domain suffixes in the `NOT query IN (...)` list. A public name that returns
`192.168.x.x` lets a web page in a user's browser talk to internal devices. Sinkholed
names show which hosts keep trying a blocked (malware, tracker) domain.

### B2.2 Resolver bypass and encrypted-DNS bootstrap

```spl
| tstats summariesonly=t count dc(DNS.query) as names values(DNS.src_port) as src_port min(_time) as first max(_time) as last
  from datamodel=Network_Resolution.DNS
  where (DNS.src=10.0.0.0/8 OR DNS.src=172.16.0.0/12 OR DNS.src=192.168.0.0/16)
    NOT (DNS.dest=10.0.0.0/8 OR DNS.dest=172.16.0.0/12 OR DNS.dest=192.168.0.0/16)
  by DNS.src DNS.src_bunit DNS.dest
| rename DNS.* as *
| eval src_port=mvindex(src_port,0,4)
| convert ctime(first) ctime(last) | sort - count
```
Hosts that talk to outside resolvers directly (your resolvers and forwarders will appear
too: exclude them). Hosts preparing DNS-over-HTTPS:
```spl
| tstats summariesonly=t count min(_time) as first max(_time) as last
  from datamodel=Network_Resolution.DNS
  where (DNS.query="dns.google" OR DNS.query="*.cloudflare-dns.com" OR DNS.query="cloudflare-dns.com" OR DNS.query="dns.quad9.net"
     OR DNS.query="doh.opendns.com" OR DNS.query="dns.nextdns.io" OR DNS.query="*.nextdns.io" OR DNS.query="dns.adguard.com"
     OR DNS.query="dns.adguard-dns.com" OR DNS.query="doh.cleanbrowsing.org" OR DNS.query="dns.mullvad.net"
     OR DNS.query="doh.dns.sb" OR DNS.query="use-application-dns.net")
  by DNS.src DNS.src_bunit DNS.query
| rename DNS.* as *
| convert ctime(first) ctime(last) | sort - count
```
After this lookup the host's DNS disappears from your logs. `use-application-dns.net` is
only the Firefox check; answer it with NXDOMAIN on your resolver to keep Firefox on your DNS.

### B2.3 Internal reconnaissance by reverse lookups

```spl
| tstats summariesonly=t count dc(DNS.query) as ptr_names values(DNS.src_port) as src_port values(DNS.dest) as dest
  from datamodel=Network_Resolution.DNS
  where DNS.query="*.in-addr.arpa"
  by _time span=10m DNS.src DNS.src_bunit
| rename DNS.* as *
| where ptr_names>=100
| stats max(ptr_names) as max_ptr_10m sum(count) as queries min(_time) as first max(_time) as last values(dest) as dest
        by src src_bunit
| convert ctime(first) ctime(last) | sort - max_ptr_10m
```
Hundreds of different PTR lookups in ten minutes = a host walking address ranges (nmap,
BloodHound, an inventory tool). Scanners and monitoring servers are the expected ones.

### B2.4 Fixed source port (weak resolver or crafted queries)

```spl
| tstats summariesonly=t count dc(DNS.src_port) as distinct_ports min(DNS.src_port) as min_port max(DNS.src_port) as max_port
    dc(DNS.query) as names values(DNS.dest) as dest
  from datamodel=Network_Resolution.DNS
  by DNS.src DNS.src_bunit
| rename DNS.* as *
| where count>=500
| eval why=case(
    distinct_ports<=5,"almost fixed source port (cache-poisoning risk if this is a resolver; or a tunnel client)",
    max_port<1024,"privileged source ports only",
    max_port-min_port<1000,"narrow source port range")
| where isnotnull(why)
| sort - count
```

### B2.5 Open resolver and amplification

```spl
| tstats summariesonly=t count dc(DNS.query) as names sum(DNS.bytes_in) as bytes_in sum(DNS.bytes_out) as bytes_out
    values(DNS.src_port) as src_port
  from datamodel=Network_Resolution.DNS
  where NOT (DNS.src=10.0.0.0/8 OR DNS.src=172.16.0.0/12 OR DNS.src=192.168.0.0/16)
    (DNS.dest=10.0.0.0/8 OR DNS.dest=172.16.0.0/12 OR DNS.dest=192.168.0.0/16)
  by DNS.src DNS.dest
| rename DNS.* as *
| eval ratio=round(max(bytes_in,bytes_out)/(min(bytes_in,bytes_out)+1),1), src_port=mvindex(src_port,0,4)
| sort - count
```
Outside clients asking your internal DNS servers. If the names are not your own zones, the
server is an open resolver. A high `ratio` with few names, repeated = it is being used to
amplify an attack on `src` (the spoofed victim).

### B2.6 Fast flux and look-alike names

Many addresses behind one name, used by few clients:
```spl
| tstats summariesonly=t count dc(DNS.host_addr) as addresses dc(DNS.src) as clients values(DNS.src) as src
    values(DNS.src_bunit) as src_bunit
  from datamodel=Network_Resolution.DNS
  where DNS.host_addr=*
  by DNS.query
| rename DNS.* as *
| where addresses>=15 AND clients<=5
| search NOT query IN ("*.akamai*","*.cloudfront.net","*.amazonaws.com","*.googlevideo.com","*.pool.ntp.org","*.fbcdn.net","*.microsoft.com")
| eval src=mvindex(src,0,9) | sort - addresses
```
Names that contain your brand but are not your domain (typosquats used for phishing):
```spl
| tstats summariesonly=t count dc(DNS.src) as clients values(DNS.src) as src values(DNS.src_bunit) as src_bunit
    values(DNS.host_addr) as host_addr min(_time) as first
  from datamodel=Network_Resolution.DNS
  where DNS.query="*yourbrand*" NOT DNS.query="*.yourdomain.tld" NOT DNS.query="yourdomain.tld"
  by DNS.query
| rename DNS.* as *
| convert ctime(first) | sort - clients
```

## B3. DNS + Web joins

### B3.1 Host headers that nobody resolved (domain fronting, hard-coded hosts)

```spl
| tstats summariesonly=t count as web_requests dc(Web.src_ip) as clients values(Web.src_ip) as src_ip
    values(Web.src_bunit) as src_bunit values(Web.src_port) as src_port values(Web.dest_ip) as dest_ip
    values(Web.dest_port) as dest_port values(Web.dest_bunit) as dest_bunit
  from datamodel=Web.Web
  where (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    NOT (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by Web.site
| eval name=lower(replace('Web.site',":\d+$",""))
| where clients<=3 AND NOT match(name,"^[\d.]+$")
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
| eval src_port=mvindex(src_port,0,4)
| table name web_requests clients src_ip src_bunit src_port dest_ip dest_port dest_bunit | sort - web_requests
```
The client sent a Host name that no one in the network ever looked up: the address was
hard-coded (malware configuration, hosts file) or the name is a cover for another
destination. Run both sides over the same time range, at least 24 hours.

### B3.2 Internal names in DNS that have a web server behind them

```spl
| tstats summariesonly=t count as dns_queries dc(DNS.src) as dns_clients
  from datamodel=Network_Resolution.DNS
  where (DNS.host_addr=10.0.0.0/8 OR DNS.host_addr=172.16.0.0/12 OR DNS.host_addr=192.168.0.0/16)
  by DNS.query DNS.host_addr
| rename DNS.query as name, DNS.host_addr as dest_ip
| join type=left dest_ip
    [| tstats summariesonly=t count as web_requests values(Web.dest_port) as dest_port values(Web.dest_bunit) as dest_bunit
         values(Web.server) as server values(Web.site) as vhosts_seen
       from datamodel=Web.Web
       where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
       by Web.dest_ip
     | rename Web.dest_ip as dest_ip]
| where isnotnull(web_requests)
| eval name_used_in_web=if(isnotnull(mvfind(vhosts_seen,"(?i)^".replace(name,"\.","\\.")."(:\d+)?$")),"yes","no")
| table name dest_ip dest_port dest_bunit server dns_clients dns_queries web_requests name_used_in_web
| sort dest_ip
```
`name_used_in_web=no` = a DNS name points to a web server but nobody browses it by that
name: an old alias, or a virtual host you do not see (HTTPS). Good input for A3.4.

---

# Part C - Malware.Malware_Attacks

## C0. Check

```spl
| tstats summariesonly=t count dc(Malware_Attacks.dest) as hosts dc(Malware_Attacks.signature) as signatures
    from datamodel=Malware.Malware_Attacks by Malware_Attacks.vendor_product Malware_Attacks.action fillnull_value="-"
```
```spl
| datamodel Malware Malware_Attacks search | head 20000
| fieldsummary maxvals=3 | search field="Malware_Attacks.*" | table field count distinct_count values
```

## C1. Infections that were not stopped

```spl
| tstats summariesonly=t count latest(Malware_Attacks.action) as last_action values(Malware_Attacks.action) as actions
    values(Malware_Attacks.file_path) as file_path values(Malware_Attacks.user) as user
    min(_time) as first max(_time) as last
  from datamodel=Malware.Malware_Attacks
  by Malware_Attacks.dest Malware_Attacks.dest_bunit Malware_Attacks.signature fillnull_value="-"
| rename Malware_Attacks.* as *
| where NOT match(last_action,"(?i)block|delet|quarantin|clean|remov")
| eval file_path=mvindex(file_path,0,4)
| convert ctime(first) ctime(last) | sort - last
```

## C2. Reinfection (same host, same malware, several days)

```spl
| tstats summariesonly=t count from datamodel=Malware.Malware_Attacks
  by _time span=1d Malware_Attacks.dest Malware_Attacks.dest_bunit Malware_Attacks.signature fillnull_value="-"
| rename Malware_Attacks.* as *
| stats dc(_time) as days sum(count) as detections min(_time) as first max(_time) as last by dest dest_bunit signature
| where days>=3
| convert ctime(first) ctime(last) | sort - days
```
The antivirus removes the file and something puts it back: a persistence mechanism
(scheduled task, service, startup script, infected share) is still there.

## C3. Outbreaks and new signatures

Spreading right now:
```spl
| tstats summariesonly=t dc(Malware_Attacks.dest) as hosts values(Malware_Attacks.dest_bunit) as dest_bunit count
  from datamodel=Malware.Malware_Attacks
  by _time span=1h Malware_Attacks.signature
| rename Malware_Attacks.* as *
| where hosts>=5
| sort - hosts
```
Signatures never seen before (run daily, seed once over 90 days):
```spl
| tstats summariesonly=t min(_time) as first_seen max(_time) as last_seen dc(Malware_Attacks.dest) as hosts
    values(Malware_Attacks.dest) as dest values(Malware_Attacks.dest_bunit) as dest_bunit
  from datamodel=Malware.Malware_Attacks where earliest=-1d@d latest=@d
  by Malware_Attacks.signature
| rename Malware_Attacks.signature as signature
| eval dest=mvindex(dest,0,9)
| inputlookup append=t malware_signatures_seen.csv
| stats min(first_seen) as first_seen max(last_seen) as last_seen max(hosts) as hosts values(dest) as dest values(dest_bunit) as dest_bunit by signature
| outputlookup malware_signatures_seen.csv
| where first_seen>=relative_time(now(),"-1d@d")
| convert ctime(first_seen) ctime(last_seen)
```

## C4. What kind of malware, and how it arrived

```spl
| tstats summariesonly=t count dc(Malware_Attacks.dest) as hosts values(Malware_Attacks.dest) as dest
    values(Malware_Attacks.dest_bunit) as dest_bunit values(Malware_Attacks.action) as action
  from datamodel=Malware.Malware_Attacks
  by Malware_Attacks.signature Malware_Attacks.file_path fillnull_value="-"
| rename Malware_Attacks.* as *
| eval s=lower(signature), fp=lower(file_path)
| eval family=case(
    match(s,"ransom|crypt(o)?lock|lockbit|conti|ryuk|wannacry|blackcat|akira"),"ransomware",
    match(s,"mimikatz|cobalt|beacon|meterpreter|metasploit|bloodhound|sharphound|rubeus|impacket|psexec|lazagne|hacktool|sliver|havoc|brute ?ratel"),"attacker tooling",
    match(s,"webshell|web shell|backdoor[.:/]?(php|jsp|asp)|c99|r57|chopper|behinder|godzilla|antsword|b374k"),"webshell",
    match(s,"miner|xmrig|coin"),"coin miner",
    match(s,"stealer|redline|vidar|raccoon|lumma|formbook|agenttesla|keylog|spy"),"information stealer",
    match(s,"exploit|cve[-_]\d{4}"),"exploit",
    match(s,"downloader|dropper|loader|emotet|qakbot|qbot|icedid|bumblebee"),"loader / downloader",
    match(s,"rat\b|remcos|njrat|asyncrat|quasar|darkcomet|backdoor|trojan"),"trojan / remote access",
    match(s,"worm|conficker|autorun"),"worm",
    match(s,"macro|x97m|w97m|o97m|vba"),"malicious document",
    match(s,"adware|pua|pup|unwanted|riskware|toolbar"),"unwanted program",
    match(s,"eicar"),"test file",
    true(),"other")
| eval arrived_by=case(
    match(fp,"content\.outlook|\\\\inetcache\\\\|olk|attachments|thunderbird"),"email attachment",
    match(fp,"\\\\downloads\\\\|/downloads/"),"browser download",
    match(fp,"^[d-z]:\\\\") AND NOT match(fp,"^[d-z]:\\\\(users|program|windows)"),"removable or secondary drive",
    match(fp,"^\\\\\\\\"),"network share",
    match(fp,"\\\\temp\\\\|/tmp/|/var/tmp/|/dev/shm/|appdata\\\\local\\\\temp"),"temp folder (dropped by another program)",
    match(fp,"\\\\appdata\\\\roaming|\\\\programdata\\\\|\\\\startup\\\\|/etc/cron|/\.config/"),"persistence location",
    match(fp,"/var/www|htdocs|public_html|wwwroot|inetpub|/webapps/|/usr/share/nginx"),"web server folder",
    match(fp,"\\\\(teams|telegram|whatsapp|skype)"),"chat application",
    true(),"unknown")
| stats sum(count) as detections dc(dest) as hosts values(dest_bunit) as dest_bunit values(action) as action
        values(signature) as signatures by family arrived_by
| eval signatures=mvindex(signatures,0,5) | sort family - detections
```

## C5. Malware inside web server folders, by web technology

```spl
| tstats summariesonly=t count values(Malware_Attacks.action) as action min(_time) as first max(_time) as last
  from datamodel=Malware.Malware_Attacks
  where (Malware_Attacks.file_path="*/var/www*" OR Malware_Attacks.file_path="*htdocs*" OR Malware_Attacks.file_path="*public_html*"
     OR Malware_Attacks.file_path="*wwwroot*" OR Malware_Attacks.file_path="*inetpub*" OR Malware_Attacks.file_path="*webapps*"
     OR Malware_Attacks.file_path="*tomcat*" OR Malware_Attacks.file_path="*/usr/share/nginx*" OR Malware_Attacks.file_path="*wp-content*"
     OR Malware_Attacks.file_path="*/storage/app*" OR Malware_Attacks.file_path="*/storage/framework*" OR Malware_Attacks.file_path="*bootstrap/cache*"
     OR Malware_Attacks.file_path="*aspnet_client*" OR Malware_Attacks.file_path="*Temporary ASP.NET Files*"
     OR Malware_Attacks.file_name="*.php" OR Malware_Attacks.file_name="*.phtml" OR Malware_Attacks.file_name="*.jsp" OR Malware_Attacks.file_name="*.jspx"
     OR Malware_Attacks.file_name="*.war" OR Malware_Attacks.file_name="*.aspx" OR Malware_Attacks.file_name="*.ashx"
     OR Malware_Attacks.signature="*webshell*" OR Malware_Attacks.signature="*Backdoor*PHP*" OR Malware_Attacks.signature="*JSP*" OR Malware_Attacks.signature="*ASP*")
  by Malware_Attacks.dest Malware_Attacks.dest_bunit Malware_Attacks.signature Malware_Attacks.file_path Malware_Attacks.file_name fillnull_value="-"
| rename Malware_Attacks.* as *
| eval fp=lower(file_path."/".file_name)
| eval web_stack=case(
    match(fp,"wp-content"),"WordPress (plugin, theme or uploads)",
    match(fp,"/storage/(app|framework)|bootstrap/cache|/public/(uploads|storage)"),"Laravel",
    match(fp,"webapps|tomcat|catalina|\.(jspx?|war)$"),"Tomcat / Java",
    match(fp,"inetpub|wwwroot|aspnet_client|temporary asp\.net|\.(aspx|ashx|asmx)$"),"IIS / ASP.NET",
    match(fp,"/usr/share/nginx"),"nginx docroot",
    match(fp,"/var/www|htdocs|public_html"),"Apache / nginx docroot",
    match(fp,"\.(php\d?|phtml|phar)$"),"PHP",
    true(),"other")
| eval where_in_site=case(
    match(fp,"upload|/files/|/media/|/images?/|/tmp/|/cache/|/storage/"),"upload / writable folder (attacker wrote it through the application)",
    match(fp,"/(plugins|themes|modules|components|vendor)/"),"plugin / module code (vulnerable or trojanised add-on)",
    true(),"application code")
| convert ctime(first) ctime(last) | sort web_stack dest
```

## C6. Who called the malicious file, and where it came from (join with Web)

```spl
| tstats summariesonly=t count values(Web.http_method) as methods values(Web.src_port) as src_port
    values(Web.http_user_agent) as ua min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where [| tstats summariesonly=t count from datamodel=Malware.Malware_Attacks
            where Malware_Attacks.file_name=* by Malware_Attacks.file_name
         | rename Malware_Attacks.file_name as fn
         | where len(fn)>=6 AND NOT match(lower(fn),"^(index|default|main|login|setup|install|update|config)\.")
         | eval "Web.uri_path"="*/".fn | fields "Web.uri_path" | head 1000]
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.uri_path
| rename Web.* as *
| eval direction=if(match(dest_ip,"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"),"someone REQUESTED it from your server (webshell use)","an internal host DOWNLOADED it (infection source)")
| eval src_port=mvindex(src_port,0,4)
| convert ctime(first) ctime(last) | sort direction first
```
Two answers in one query: for a webshell on your server it lists the attacker IPs that
used it; for malware on a workstation it gives the URL and server it was downloaded from
(new IOC: block it and search who else went there).

## C7. One hash, many names; hash list for IOC sharing

```spl
| tstats summariesonly=t count dc(Malware_Attacks.dest) as hosts dc(Malware_Attacks.file_name) as names
    values(Malware_Attacks.file_name) as file_names values(Malware_Attacks.signature) as signature
    values(Malware_Attacks.dest_bunit) as dest_bunit min(_time) as first max(_time) as last
  from datamodel=Malware.Malware_Attacks
  where Malware_Attacks.file_hash=*
  by Malware_Attacks.file_hash
| rename Malware_Attacks.* as *
| eval masquerading=if(names>=3,"same file under several names","-"), file_names=mvindex(file_names,0,5)
| convert ctime(first) ctime(last) | sort - hosts
```

## C8. Exploit detections on hosts that really have that vulnerability

```spl
| tstats summariesonly=t count as detections max(_time) as last_detection
  from datamodel=Malware.Malware_Attacks
  where Malware_Attacks.signature="*CVE*"
  by Malware_Attacks.dest Malware_Attacks.dest_bunit Malware_Attacks.signature
| rename Malware_Attacks.* as *
| rex field=signature "(?i)(?<cve>CVE[-_]\d{4}[-_]\d{4,7})"
| eval cve=upper(replace(cve,"_","-"))
| where isnotnull(cve)
| join type=left dest cve
    [| tstats summariesonly=t count as scanner_findings max(Vulnerabilities.cvss) as cvss
       from datamodel=Vulnerabilities.Vulnerabilities where Vulnerabilities.cve=*
       by Vulnerabilities.dest Vulnerabilities.cve
     | rename Vulnerabilities.dest as dest, Vulnerabilities.cve as cve]
| eval verdict=if(isnotnull(scanner_findings),"EXPLOIT SEEN and host is vulnerable","exploit seen, host not reported vulnerable")
| convert ctime(last_detection) | sort verdict - cvss
```
(`join` keeps 50,000 rows from the inner search; that is enough for one CVE list.)

---

# Part D - Email.All_Email

## D0. Check

```spl
| tstats summariesonly=t count dc(All_Email.src_user) as senders dc(All_Email.recipient) as recipients
    from datamodel=Email.All_Email by All_Email.vendor_product All_Email.action All_Email.protocol fillnull_value="-"
```
```spl
| datamodel Email All_Email search | head 20000
| fieldsummary maxvals=3 | search field="All_Email.*" | table field count distinct_count values
```

## D1. Dangerous attachments

```spl
| tstats summariesonly=t count dc(All_Email.recipient) as recipients values(All_Email.recipient) as recipient
    values(All_Email.subject) as subject values(All_Email.action) as action values(All_Email.file_hash) as file_hash
    min(_time) as first max(_time) as last
  from datamodel=Email.All_Email
  where (All_Email.file_name="*.exe" OR All_Email.file_name="*.scr" OR All_Email.file_name="*.com" OR All_Email.file_name="*.pif"
     OR All_Email.file_name="*.js" OR All_Email.file_name="*.jse" OR All_Email.file_name="*.vbs" OR All_Email.file_name="*.vbe"
     OR All_Email.file_name="*.wsf" OR All_Email.file_name="*.hta" OR All_Email.file_name="*.lnk" OR All_Email.file_name="*.bat"
     OR All_Email.file_name="*.cmd" OR All_Email.file_name="*.ps1" OR All_Email.file_name="*.msi" OR All_Email.file_name="*.jar"
     OR All_Email.file_name="*.iso" OR All_Email.file_name="*.img" OR All_Email.file_name="*.vhd*" OR All_Email.file_name="*.one"
     OR All_Email.file_name="*.docm" OR All_Email.file_name="*.xlsm" OR All_Email.file_name="*.xlsb" OR All_Email.file_name="*.pptm"
     OR All_Email.file_name="*.xll" OR All_Email.file_name="*.chm" OR All_Email.file_name="*.html" OR All_Email.file_name="*.htm"
     OR All_Email.file_name="*.shtml" OR All_Email.file_name="*.svg" OR All_Email.file_name="*.zip" OR All_Email.file_name="*.rar"
     OR All_Email.file_name="*.7z" OR All_Email.file_name="*.ace" OR All_Email.file_name="*.gz" OR All_Email.file_name="*.cab")
  by All_Email.src_user All_Email.src All_Email.file_name fillnull_value="-"
| rename All_Email.* as *
| eval f=lower(file_name)
| eval risk=case(
    match(f,"\.(pdf|docx?|xlsx?|jpe?g|png|txt)\.[a-z0-9]{2,4}$") OR match(f,"\s{5,}\."),"double extension / hidden extension",
    match(f,"\.(exe|scr|com|pif|msi|jar|bat|cmd|ps1)$"),"program",
    match(f,"\.(js|jse|vbs|vbe|wsf|hta|lnk|chm|xll)$"),"script / shortcut",
    match(f,"\.(iso|img|vhdx?)$"),"disk image (hides files from mark-of-the-web)",
    match(f,"\.(docm|xlsm|xlsb|pptm|one)$"),"macro / OneNote document",
    match(f,"\.(html?|shtml|svg)$"),"HTML / SVG (login page inside the attachment)",
    true(),"archive")
| eval recipient=mvindex(recipient,0,4), subject=mvindex(subject,0,2)
| convert ctime(first) ctime(last) | sort risk - recipients
```

## D2. Campaigns (same subject, file or link sent by many senders)

```spl
| tstats summariesonly=t count dc(All_Email.src_user) as senders dc(All_Email.recipient) as recipients
    dc(All_Email.src) as sending_ips values(All_Email.file_name) as file_name values(All_Email.action) as action
    min(_time) as first max(_time) as last
  from datamodel=Email.All_Email
  by All_Email.subject
| rename All_Email.* as *
| where senders>=5 AND recipients>=10
| eval file_name=mvindex(file_name,0,4)
| convert ctime(first) ctime(last) | sort - recipients
```
Newsletters have one sender; a phishing wave has many senders with the same subject.
Same idea `by All_Email.file_hash` (where `All_Email.file_hash=*`) catches one attachment
sent under different subjects.

## D3. First-seen sender domains that send links or files (run daily)

```spl
| tstats summariesonly=t min(_time) as first_seen max(_time) as last_seen count dc(All_Email.recipient) as recipients
  from datamodel=Email.All_Email
  where earliest=-1d@d latest=@d (All_Email.url=* OR All_Email.file_name=*)
  by All_Email.src_user
| eval domain=lower(replace('All_Email.src_user',"^.*@",""))
| stats min(first_seen) as first_seen max(last_seen) as last_seen sum(count) as mails max(recipients) as recipients by domain
| inputlookup append=t email_domains_seen.csv
| stats min(first_seen) as first_seen max(last_seen) as last_seen sum(mails) as mails max(recipients) as recipients by domain
| outputlookup email_domains_seen.csv
| where first_seen>=relative_time(now(),"-1d@d")
| convert ctime(first_seen) ctime(last_seen) | sort - recipients
```
Seed once over 60 days by changing `earliest`.

## D4. Spoofing and reply-to tricks

Your own domain as sender, coming from an outside server:
```spl
| tstats summariesonly=t count dc(All_Email.recipient) as recipients values(All_Email.subject) as subject values(All_Email.action) as action
  from datamodel=Email.All_Email
  where All_Email.src_user="*@yourdomain.tld"
    NOT (All_Email.src=10.0.0.0/8 OR All_Email.src=172.16.0.0/12 OR All_Email.src=192.168.0.0/16)
  by All_Email.src All_Email.src_user
| rename All_Email.* as *
| eval subject=mvindex(subject,0,3) | sort - recipients
```
Exclude the outside services that legitimately send as you (mail gateway, newsletter
provider). Replies redirected to another domain (business email compromise):
```spl
| tstats summariesonly=t count dc(All_Email.recipient) as recipients values(All_Email.subject) as subject
  from datamodel=Email.All_Email
  where All_Email.return_addr=*
  by All_Email.src_user All_Email.return_addr
| rename All_Email.* as *
| eval from_domain=lower(replace(src_user,"^.*@","")), reply_domain=lower(replace(return_addr,"^.*@",""))
| where from_domain!=reply_domain
| eval free_mail=if(match(reply_domain,"gmail\.|yahoo\.|outlook\.|hotmail\.|proton|gmx\.|mail\.ru|yandex\."),"reply goes to a free mailbox","-")
| eval subject=mvindex(subject,0,3) | sort - free_mail - recipients
```

## D5. Links in mail, and who clicked them (join with Web and DNS)

Suspicious links:
```spl
| tstats summariesonly=t count dc(All_Email.recipient) as recipients values(All_Email.src_user) as senders
    values(All_Email.subject) as subject
  from datamodel=Email.All_Email
  where All_Email.url=*
  by All_Email.url
| rename All_Email.* as *
| rex field=url "^(?:[a-z]+://)?(?<url_host>[^/:?#]+)"
| eval h=lower(url_host)
| eval why=mvappend(
    if(match(h,"^[\d.]+$"),"IP address link",null()),
    if(match(h,"^(bit\.ly|t\.co|tinyurl\.com|goo\.gl|is\.gd|cutt\.ly|rb\.gy|ow\.ly|rebrand\.ly|shorturl\.at|t\.ly)$"),"link shortener",null()),
    if(match(h,"ngrok|trycloudflare\.com|pages\.dev|workers\.dev|web\.app|firebaseapp\.com|glitch\.me|netlify\.app|vercel\.app|github\.io|weebly\.com|blogspot\.|sites\.google\.com|forms\.(gle|office\.com)|typeform\.com|jotform\.com"),"free hosting / form service",null()),
    if(match(h,"\.(zip|mov|top|xyz|tk|ml|ga|cf|gq|icu|click|link|buzz|monster|sbs|cyou|rest)$"),"cheap or abused TLD",null()),
    if(match(h,"(^|\.)xn--"),"punycode name",null()),
    if(match(lower(url),"(login|signin|verify|secure|account|update|password|webmail|office365|microsoft|outlook).*\.(php|html?)"),"login-like page",null()),
    if(match(url,"@[^/]*/") OR match(url,"%40"),"user@host trick in the URL",null()))
| where isnotnull(why)
| eval senders=mvindex(senders,0,4), subject=mvindex(subject,0,2)
| table url_host why recipients senders subject url count | sort - recipients
```
Who visited the hosts found in rare mail links:
```spl
| tstats summariesonly=t count values(Web.src_port) as src_port values(Web.http_method) as methods
    values(Web.uri_path) as paths min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    [| tstats summariesonly=t count dc(All_Email.src_user) as senders from datamodel=Email.All_Email
         where All_Email.url=* by All_Email.url
     | rex field=All_Email.url "^(?:[a-z]+://)?(?<h>[^/:?#]+)"
     | stats sum(count) as mails by h | where mails<=20
     | eval "Web.site"=h."*" | fields "Web.site" | head 3000]
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site
| rename Web.* as *
| eval posted_data=if(isnotnull(mvfind(methods,"POST")),"YES - something was submitted","no")
| eval src_port=mvindex(src_port,0,4), paths=mvindex(paths,0,4)
| convert ctime(first) ctime(last) | sort - posted_data first
```
`posted_data=YES` on a phishing host = the user typed something in (probably a password):
reset that account. For HTTPS sites that the Web model cannot see, use the same subsearch
against DNS (`"DNS.query"=h` instead of `"Web.site"=h."*"`, grouped
`by DNS.src DNS.src_bunit DNS.query`).

## D6. Data leaving by mail

```spl
| tstats summariesonly=t count sum(All_Email.size) as bytes dc(All_Email.recipient) as recipients
    values(All_Email.recipient) as recipient dc(All_Email.file_name) as files values(All_Email.file_name) as file_name
  from datamodel=Email.All_Email
  where All_Email.src_user="*@yourdomain.tld"
    (All_Email.recipient="*@gmail.com" OR All_Email.recipient="*@yahoo.com" OR All_Email.recipient="*@outlook.com"
     OR All_Email.recipient="*@hotmail.com" OR All_Email.recipient="*@proton.me" OR All_Email.recipient="*@protonmail.com"
     OR All_Email.recipient="*@icloud.com" OR All_Email.recipient="*@yandex.*" OR All_Email.recipient="*@mail.ru" OR All_Email.recipient="*@gmx.*")
  by All_Email.src_user All_Email.src_user_bunit fillnull_value="-"
| rename All_Email.* as *
| eval MB=round(bytes/1048576,1), recipient=mvindex(recipient,0,4), file_name=mvindex(file_name,0,9)
| where MB>=20 OR files>=10
| sort - MB
```
Automatic forwarding (one internal mailbox, one outside address, steady volume):
```spl
| tstats summariesonly=t count from datamodel=Email.All_Email
  where All_Email.src_user="*@yourdomain.tld" NOT All_Email.recipient="*@yourdomain.tld"
  by _time span=1d All_Email.src_user All_Email.recipient
| rename All_Email.* as *
| stats dc(_time) as days sum(count) as mails by src_user recipient
| where days>=10 AND mails>=50
| sort - mails
```
A forwarding rule to an outside mailbox is the usual trace left after an account takeover.

## D7. Compromised sender (spam burst from one account or host)

```spl
| tstats summariesonly=t count dc(All_Email.recipient) as recipients dc(All_Email.subject) as subjects
  from datamodel=Email.All_Email
  where All_Email.src_user="*@yourdomain.tld"
  by _time span=1h All_Email.src_user All_Email.src
| rename All_Email.* as *
| eventstats avg(recipients) as normal stdev(recipients) as sd by src_user
| where recipients>=50 AND recipients>normal+3*sd
| sort - recipients
```

## D8. Reset and verification mail floods (account takeover, mail bombing)

```spl
| tstats summariesonly=t count dc(All_Email.src_user) as senders values(All_Email.src_user) as from
  from datamodel=Email.All_Email
  where (All_Email.subject="*password*" OR All_Email.subject="*reset*" OR All_Email.subject="*verif*" OR All_Email.subject="*confirm*"
     OR All_Email.subject="*code*" OR All_Email.subject="*OTP*" OR All_Email.subject="*sign-in*" OR All_Email.subject="*login*"
     OR All_Email.subject="*subscri*" OR All_Email.subject="*welcome*" OR All_Email.subject="*رمز*" OR All_Email.subject="*تایید*")
  by _time span=1h All_Email.recipient
| rename All_Email.* as *
| where count>=15 OR senders>=10
| eval from=mvindex(from,0,9) | sort - count
```
Many resets from one service = someone is trying to take that account. Hundreds of
sign-up confirmations from many services = mail bombing, used to bury one important
message (a bank or purchase alert) in noise.

## D9. Web servers that send mail

```spl
| tstats summariesonly=t count dc(All_Email.recipient) as recipients values(All_Email.src_user) as senders
    values(All_Email.subject) as subject min(_time) as first max(_time) as last
  from datamodel=Email.All_Email
  where [| tstats summariesonly=t count from datamodel=Web.Web
            where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
            by Web.dest_ip | rename Web.dest_ip as "All_Email.src" | fields "All_Email.src"]
  by All_Email.src
| rename All_Email.* as *
| eval senders=mvindex(senders,0,5), subject=mvindex(subject,0,5)
| convert ctime(first) ctime(last) | sort - recipients
```
Contact forms and password-reset pages are expected. A web server that suddenly mails
hundreds of outside recipients has an abused form or a PHP mailer script dropped by an
attacker.

## D10. Technology discovery from mail

System accounts and notification subjects reveal what runs where:
```spl
| tstats summariesonly=t count values(All_Email.subject) as subject min(_time) as first max(_time) as last
  from datamodel=Email.All_Email
  where (All_Email.src_user="www-data@*" OR All_Email.src_user="apache@*" OR All_Email.src_user="nginx@*" OR All_Email.src_user="tomcat@*"
     OR All_Email.src_user="root@*" OR All_Email.src_user="nobody@*" OR All_Email.src_user="wordpress@*" OR All_Email.src_user="jenkins@*"
     OR All_Email.src_user="gitlab@*" OR All_Email.src_user="zabbix@*" OR All_Email.src_user="nagios@*" OR All_Email.src_user="grafana@*"
     OR All_Email.src_user="mysql@*" OR All_Email.src_user="postgres@*" OR All_Email.src_user="oracle@*" OR All_Email.src_user="backup@*"
     OR All_Email.src_user="cron@*" OR All_Email.src_user="logwatch@*" OR All_Email.src_user="fail2ban@*" OR All_Email.src_user="splunk@*"
     OR All_Email.subject="Cron <*" OR All_Email.subject="*[Jenkins]*" OR All_Email.subject="*GitLab*" OR All_Email.subject="*Zabbix*"
     OR All_Email.subject="*[Alerting]*" OR All_Email.subject="*Fail2Ban*" OR All_Email.subject="*Logwatch*" OR All_Email.subject="*[WordPress]*"
     OR All_Email.subject="*Laravel*" OR All_Email.subject="*Veeam*" OR All_Email.subject="*ESXi*" OR All_Email.subject="*iDRAC*"
     OR All_Email.subject="*Synology*" OR All_Email.subject="*mdadm*" OR All_Email.subject="*SMART error*" OR All_Email.subject="*ZFS*"
     OR All_Email.subject="*Proxmox*" OR All_Email.subject="*UPS*" OR All_Email.subject="*certificate*expir*")
  by All_Email.src All_Email.src_user
| rename All_Email.* as *
| eval local=lower(replace(src_user,"@.*$","")), sub=lower(mvjoin(subject," | "))
| eval tech=case(
    local="www-data","Debian / Ubuntu web server (Apache, nginx or PHP-FPM user)",
    local="apache","RHEL-family Apache httpd",
    local="nginx","nginx (RHEL-family user)",
    local="tomcat","Tomcat",
    match(local,"wordpress") OR match(sub,"\[wordpress\]"),"WordPress",
    match(sub,"laravel"),"Laravel application",
    match(local,"jenkins") OR match(sub,"\[jenkins\]"),"Jenkins",
    match(local,"gitlab") OR match(sub,"gitlab"),"GitLab",
    match(local,"zabbix") OR match(sub,"zabbix"),"Zabbix",
    match(local,"nagios"),"Nagios",
    match(local,"grafana") OR match(sub,"\[alerting\]"),"Grafana",
    match(local,"mysql|postgres|oracle"),"database server",
    match(sub,"fail2ban"),"Fail2Ban",
    match(sub,"logwatch"),"Logwatch",
    match(sub,"veeam"),"Veeam",
    match(sub,"esxi|idrac|proxmox"),"hypervisor / server hardware",
    match(sub,"synology|mdadm|smart error|zfs|ups"),"storage / hardware alerts",
    match(sub,"^cron <|\| cron <"),"Linux host with cron jobs",
    match(sub,"certificate.*expir"),"certificate expiry notice",
    true(),"system account")
| eval subject=mvindex(subject,0,3)
| table src src_user tech count subject first last
| convert ctime(first) ctime(last) | sort tech src
```
`Cron <www-data@host>` mail tells you the host name, that it is Debian-based and runs a
web application with scheduled jobs (Laravel scheduler, WordPress cron).

Outside services your people and systems are signed up to:
```spl
| tstats summariesonly=t count dc(All_Email.recipient) as recipients values(All_Email.recipient) as recipient
  from datamodel=Email.All_Email
  where (All_Email.src_user="*@github.com" OR All_Email.src_user="*@gitlab.com" OR All_Email.src_user="*@atlassian.com" OR All_Email.src_user="*@atlassian.net"
     OR All_Email.src_user="*@amazonaws.com" OR All_Email.src_user="*@aws.amazon.com" OR All_Email.src_user="*@microsoft.com"
     OR All_Email.src_user="*@azure.com" OR All_Email.src_user="*@google.com" OR All_Email.src_user="*@cloudflare.com"
     OR All_Email.src_user="*@digitalocean.com" OR All_Email.src_user="*@hetzner.com" OR All_Email.src_user="*@ovh.*"
     OR All_Email.src_user="*@arvancloud.*" OR All_Email.src_user="*@sentry.io" OR All_Email.src_user="*@newrelic.com"
     OR All_Email.src_user="*@datadoghq.com" OR All_Email.src_user="*@pagerduty.com" OR All_Email.src_user="*@slack.com"
     OR All_Email.src_user="*@docker.com" OR All_Email.src_user="*@npmjs.com" OR All_Email.src_user="*@letsencrypt.org"
     OR All_Email.src_user="*@jetbrains.com" OR All_Email.src_user="*@heroku.com" OR All_Email.src_user="*@vercel.com"
     OR All_Email.src_user="*@netlify.com" OR All_Email.src_user="*@laravel.com" OR All_Email.src_user="*@namecheap.com"
     OR All_Email.src_user="*@godaddy.com" OR All_Email.src_user="*@stripe.com" OR All_Email.src_user="*@zoom.us")
  by All_Email.src_user
| eval service=lower(replace('All_Email.src_user',"^.*@",""))
| stats sum(count) as mails dc(recipient) as accounts values(recipient) as who by service
| eval who=mvindex(who,0,9) | sort - accounts
```
A list of cloud and SaaS accounts tied to company mailboxes (including ones IT does not
know about). Registrar, cloud and certificate notices going to a personal or ex-employee
mailbox are a takeover risk.

---

# Part E - Vulnerabilities.Vulnerabilities

## E0. Check

```spl
| tstats summariesonly=t count dc(Vulnerabilities.dest) as hosts dc(Vulnerabilities.signature) as findings
    max(_time) as last_scan
  from datamodel=Vulnerabilities.Vulnerabilities by Vulnerabilities.vendor_product Vulnerabilities.severity fillnull_value="-"
| convert ctime(last_scan)
```
```spl
| datamodel Vulnerabilities Vulnerabilities search | head 20000
| fieldsummary maxvals=3 | search field="Vulnerabilities.*" | table field count distinct_count values
```
The joins below need `Vulnerabilities.dest` to be an IP address. If your scanner reports
host names, add a lookup (asset list or the DNS map from B1.3) to translate.

## E1. Technology inventory from scanner findings

```spl
| tstats summariesonly=t count max(Vulnerabilities.cvss) as max_cvss dc(Vulnerabilities.cve) as cves
    values(Vulnerabilities.severity) as severity
  from datamodel=Vulnerabilities.Vulnerabilities
  by Vulnerabilities.dest Vulnerabilities.dest_bunit Vulnerabilities.signature fillnull_value="-"
| rename Vulnerabilities.* as *
| eval s=lower(signature)
| eval tech=case(
    match(s,"tomcat"),"Tomcat",
    match(s,"apache (http|httpd)|apache [12]\.|httpd"),"Apache httpd",
    match(s,"nginx"),"nginx",
    match(s,"\biis\b|internet information"),"IIS",
    match(s,"laravel"),"Laravel",
    match(s,"symfony"),"Symfony",
    match(s,"wordpress"),"WordPress",
    match(s,"drupal"),"Drupal",
    match(s,"joomla"),"Joomla",
    match(s,"phpmyadmin"),"phpMyAdmin",
    match(s,"\bphp\b"),"PHP",
    match(s,"log4j"),"Log4j",
    match(s,"spring"),"Spring",
    match(s,"struts"),"Struts",
    match(s,"jboss|wildfly"),"JBoss / WildFly",
    match(s,"weblogic"),"WebLogic",
    match(s,"\bjava\b|\bjre\b|\bjdk\b|openjdk"),"Java runtime",
    match(s,"\.net|asp\.net"),".NET",
    match(s,"node\.?js"),"Node.js",
    match(s,"python"),"Python",
    match(s,"jquery|bootstrap|angular"),"JavaScript library",
    match(s,"openssl"),"OpenSSL",
    match(s,"openssh|\bssh\b"),"SSH",
    match(s,"ssl|tls|certificate|cipher"),"TLS configuration",
    match(s,"mysql|mariadb"),"MySQL / MariaDB",
    match(s,"postgres"),"PostgreSQL",
    match(s,"mongodb"),"MongoDB",
    match(s,"redis"),"Redis",
    match(s,"elasticsearch|kibana"),"Elastic",
    match(s,"sql server|mssql"),"SQL Server",
    match(s,"oracle"),"Oracle",
    match(s,"exchange"),"Exchange",
    match(s,"sharepoint"),"SharePoint",
    match(s,"jenkins"),"Jenkins",
    match(s,"gitlab"),"GitLab",
    match(s,"confluence|jira"),"Atlassian",
    match(s,"docker|kubernetes|containerd"),"Containers",
    match(s,"vmware|esxi|vcenter"),"VMware",
    match(s,"smb|samba"),"SMB / Samba",
    match(s,"windows"),"Windows",
    match(s,"linux kernel|ubuntu|debian|centos|red hat|rhel"),"Linux",
    true(),null())
| where isnotnull(tech)
| stats dc(signature) as findings max(max_cvss) as max_cvss values(severity) as severity
        values(signature) as examples by dest dest_bunit tech
| eval examples=mvindex(examples,0,2) | sort dest - max_cvss
```
Scanner findings name software and versions: this is the most exact technology list you
have. Compare it with A1.1 / A1.2 (seen on the wire) and B1.2 (seen in DNS).

## E2. Exposed to the internet AND vulnerable

```spl
| tstats summariesonly=t count as web_requests dc(Web.src_ip) as ext_clients values(Web.dest_port) as dest_port
    values(Web.dest_bunit) as dest_bunit values(Web.site) as sites values(Web.server) as server
  from datamodel=Web.Web
  where NOT (Web.src_ip=10.0.0.0/8 OR Web.src_ip=172.16.0.0/12 OR Web.src_ip=192.168.0.0/16)
    (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by Web.dest_ip
| rename Web.dest_ip as dest
| join type=inner dest
    [| tstats summariesonly=t dc(Vulnerabilities.signature) as findings max(Vulnerabilities.cvss) as max_cvss
         values(Vulnerabilities.cve) as cve values(Vulnerabilities.signature) as signature
       from datamodel=Vulnerabilities.Vulnerabilities
       where (Vulnerabilities.severity=critical OR Vulnerabilities.severity=high)
       by Vulnerabilities.dest
     | rename Vulnerabilities.dest as dest]
| eval priority=round(max_cvss*log(ext_clients+1,10),1), cve=mvindex(cve,0,9), signature=mvindex(signature,0,4), sites=mvindex(sites,0,4)
| table dest dest_port dest_bunit sites server ext_clients findings max_cvss priority cve signature
| sort - priority
```
The patch-first list: servers that outside addresses already reach and that carry high or
critical findings. `priority` = CVSS weighted by how many outside clients reach the server.

## E3. Attacked AND vulnerable (the attack matches a CVE the host has)

```spl
| tstats summariesonly=t count values(Web.src_port) as src_port values(Web.server) as server
    min(_time) as first max(_time) as last
  from datamodel=Web.Web
  where (Web.url="*jndi*" OR Web.http_user_agent="*jndi*" OR Web.form_data="*jndi*"
     OR Web.uri_query="*class.module*" OR Web.form_data="*class.module*"
     OR Web.uri_path="*/_ignition/execute-solution*" OR Web.uri_path="*eval-stdin.php*"
     OR Web.uri_query="*allow_url_include*" OR Web.uri_path="*/cgi-bin/.%2e/*" OR Web.uri_path="*/cgi-bin/%%32%65*"
     OR Web.uri_path="*/functionRouter*" OR Web.uri_path="*/actuator/gateway/routes*"
     OR Web.uri_path="*autodiscover.json*" OR Web.uri_path="*/mgmt/tm/util/bash*" OR Web.uri_path="*/vpns/*"
     OR Web.uri_path="*/remote/fgt_lang*" OR Web.uri_path="*/pages/createpage-entervariables.action*"
     OR Web.uri_path="*/setup/setupadministrator.action*" OR Web.uri_path="*/wls-wsat/*" OR Web.uri_path="*/moveitisapi/*"
     OR Web.uri_path="*Telerik.Web.UI.WebResource.axd*" OR Web.uri_path="*/solr/admin/cores*" OR Web.uri_path="*/druid/indexer/*")
  by Web.src_ip Web.src_bunit Web.dest_ip Web.dest_port Web.dest_bunit Web.site Web.http_method Web.uri_path Web.uri_query fillnull_value="-"
| rename Web.* as *
| eval u=lower(uri_path."?".uri_query), m=upper(http_method)
| eval cve=case(
    match(u,"/_ignition/execute-solution"),"CVE-2021-3129",
    match(u,"eval-stdin\.php"),"CVE-2017-9841",
    match(u,"allow_url_include"),"CVE-2024-4577",
    match(u,"/cgi-bin/(\.%2e|%%32%65)"),"CVE-2021-41773",
    match(u,"class\.module"),"CVE-2022-22965",
    match(u,"/functionrouter"),"CVE-2022-22963",
    match(u,"/actuator/gateway/routes"),"CVE-2022-22947",
    match(u,"autodiscover\.json"),"CVE-2021-34473",
    match(u,"/mgmt/tm/util/bash"),"CVE-2022-1388",
    match(u,"/vpns/"),"CVE-2019-19781",
    match(u,"/remote/fgt_lang"),"CVE-2018-13379",
    match(u,"createpage-entervariables"),"CVE-2021-26084",
    match(u,"setupadministrator\.action"),"CVE-2023-22515",
    match(u,"/wls-wsat/"),"CVE-2017-10271",
    match(u,"/moveitisapi/"),"CVE-2023-34362",
    match(u,"telerik\.web\.ui\.webresource"),"CVE-2019-18935",
    true(),"CVE-2021-44228")
| stats sum(count) as attempts values(src_ip) as src_ip values(src_bunit) as src_bunit values(src_port) as src_port
        values(server) as server min(first) as first max(last) as last by dest_ip dest_port dest_bunit site cve
| eval dest=dest_ip
| join type=left dest cve
    [| tstats summariesonly=t count as scanner_hits max(Vulnerabilities.cvss) as cvss
       from datamodel=Vulnerabilities.Vulnerabilities where Vulnerabilities.cve=*
       by Vulnerabilities.dest Vulnerabilities.cve
     | rename Vulnerabilities.dest as dest, Vulnerabilities.cve as cve]
| eval verdict=case(isnotnull(scanner_hits),"ATTACKED AND VULNERABLE", server!="-" AND isnotnull(server),"attacked, server answered, not reported vulnerable", true(),"attacked")
| eval src_ip=mvindex(src_ip,0,9), src_port=mvindex(src_port,0,4)
| fields - dest
| convert ctime(first) ctime(last) | sort verdict - attempts
```
If the scanner stores several CVEs in one multivalue `cve` field, the join still matches
per value. `ATTACKED AND VULNERABLE` is an incident until proven otherwise: check the
outbound callbacks from that server (web pack section 12.2).

## E4. Scan coverage gap (web servers the scanner never looked at)

```spl
| tstats summariesonly=t count as web_requests dc(Web.src_ip) as clients values(Web.dest_port) as dest_port
    values(Web.dest_bunit) as dest_bunit values(Web.server) as server
  from datamodel=Web.Web
  where (Web.dest_ip=10.0.0.0/8 OR Web.dest_ip=172.16.0.0/12 OR Web.dest_ip=192.168.0.0/16)
  by Web.dest_ip
| rename Web.dest_ip as dest
| join type=left dest
    [| tstats summariesonly=t max(_time) as last_scan dc(Vulnerabilities.signature) as findings
       from datamodel=Vulnerabilities.Vulnerabilities by Vulnerabilities.dest
     | rename Vulnerabilities.dest as dest]
| eval gap=case(isnull(last_scan),"never scanned", last_scan<relative_time(now(),"-30d"),"last scan older than 30 days")
| where isnotnull(gap)
| convert ctime(last_scan) | sort gap - clients
```
Run the inner search over "All time". Same idea works with DNS (B1.3 IPs) and with the
mail-sending hosts of D10 to find servers nobody scans.

## E5. Age of findings, what is new, what was fixed

```spl
| tstats summariesonly=t min(_time) as first_seen max(_time) as last_seen max(Vulnerabilities.cvss) as cvss
    values(Vulnerabilities.cve) as cve
  from datamodel=Vulnerabilities.Vulnerabilities
  by Vulnerabilities.dest Vulnerabilities.dest_bunit Vulnerabilities.signature Vulnerabilities.severity fillnull_value="-"
| rename Vulnerabilities.* as *
| eventstats max(last_seen) as host_last_scan by dest
| eval state=case(
    last_seen<host_last_scan-86400,"fixed (not in the latest scan)",
    first_seen>=relative_time(now(),"-7d"),"new this week",
    true(),"open")
| eval age_days=round((now()-first_seen)/86400), cve=mvindex(cve,0,4)
| where state!="open" OR (age_days>=30 AND (severity="critical" OR severity="high"))
| convert ctime(first_seen) ctime(last_seen)
| sort state - cvss - age_days
```
Use a long time range (90 days or more). "open" rows are kept only when they are high or
critical and older than 30 days: these are the missed deadlines.

## E6. Top CVEs and risk by business unit

```spl
| tstats summariesonly=t dc(Vulnerabilities.dest) as hosts max(Vulnerabilities.cvss) as cvss
    values(Vulnerabilities.signature) as signature values(Vulnerabilities.dest_bunit) as dest_bunit
  from datamodel=Vulnerabilities.Vulnerabilities
  where Vulnerabilities.cve=*
  by Vulnerabilities.cve
| rename Vulnerabilities.* as *
| eval signature=mvindex(signature,0,1), fix_value=round(cvss*hosts)
| sort - fix_value | head 50
```
`fix_value` = which single patch removes the most risk.
```spl
| tstats summariesonly=t dc(Vulnerabilities.signature) as findings max(Vulnerabilities.cvss) as max_cvss
  from datamodel=Vulnerabilities.Vulnerabilities
  by Vulnerabilities.dest_bunit Vulnerabilities.dest Vulnerabilities.severity fillnull_value="-"
| rename Vulnerabilities.* as *
| eval crit=if(severity="critical",findings,0), high=if(severity="high",findings,0)
| stats dc(dest) as hosts sum(crit) as critical sum(high) as high max(max_cvss) as worst_cvss by dest_bunit
| eval per_host=round((critical*3+high)/hosts,1)
| sort - per_host
```

## E7. Hygiene findings (not CVEs, but easy wins for attackers)

```spl
| tstats summariesonly=t dc(Vulnerabilities.dest) as hosts values(Vulnerabilities.dest) as dest
    values(Vulnerabilities.dest_bunit) as dest_bunit
  from datamodel=Vulnerabilities.Vulnerabilities
  where (Vulnerabilities.signature="*unsupported*" OR Vulnerabilities.signature="*end of life*" OR Vulnerabilities.signature="*end-of-life*"
     OR Vulnerabilities.signature="*obsolete*" OR Vulnerabilities.signature="*default*password*" OR Vulnerabilities.signature="*default*credential*"
     OR Vulnerabilities.signature="*anonymous*" OR Vulnerabilities.signature="*SSLv*" OR Vulnerabilities.signature="*TLS*1.0*"
     OR Vulnerabilities.signature="*self-signed*" OR Vulnerabilities.signature="*expired*" OR Vulnerabilities.signature="*weak*cipher*"
     OR Vulnerabilities.signature="*directory listing*" OR Vulnerabilities.signature="*directory browsing*" OR Vulnerabilities.signature="*phpinfo*"
     OR Vulnerabilities.signature="*.git*" OR Vulnerabilities.signature="*backup file*" OR Vulnerabilities.signature="*debug*"
     OR Vulnerabilities.signature="*TRACE*" OR Vulnerabilities.signature="*cleartext*" OR Vulnerabilities.signature="*clear text*"
     OR Vulnerabilities.signature="*SMB*signing*" OR Vulnerabilities.signature="*SNMP*public*")
  by Vulnerabilities.signature
| rename Vulnerabilities.* as *
| eval s=lower(signature)
| eval group=case(
    match(s,"unsupported|end.of.life|obsolete"),"software without security updates",
    match(s,"default.*(password|credential)|anonymous|snmp.*public"),"default or missing authentication",
    match(s,"sslv|tls.*1\.0|self-signed|expired|weak.*cipher"),"weak TLS / certificates",
    match(s,"directory (listing|browsing)|phpinfo|\.git|backup file|debug|trace"),"information exposure on web servers",
    true(),"cleartext / unsigned protocols")
| eval dest=mvindex(dest,0,9)
| sort group - hosts
```

## E8. Hosts that are both infected and badly patched

```spl
| tstats summariesonly=t dc(Malware_Attacks.signature) as malware_kinds values(Malware_Attacks.signature) as malware
    max(_time) as last_detection
  from datamodel=Malware.Malware_Attacks
  by Malware_Attacks.dest Malware_Attacks.dest_bunit
| rename Malware_Attacks.* as *
| join type=inner dest
    [| tstats summariesonly=t dc(Vulnerabilities.signature) as high_findings max(Vulnerabilities.cvss) as max_cvss
       from datamodel=Vulnerabilities.Vulnerabilities
       where (Vulnerabilities.severity=critical OR Vulnerabilities.severity=high)
       by Vulnerabilities.dest | rename Vulnerabilities.dest as dest]
| eval malware=mvindex(malware,0,4)
| convert ctime(last_detection) | sort - max_cvss - malware_kinds
```

---

# Part F - Other data models

Field names here are the CIM defaults; check them the same way as in C0 before use.

## F1. Network_Traffic: services by port (technology you cannot see in HTTP)

```spl
| tstats summariesonly=t count dc(All_Traffic.src_ip) as clients values(All_Traffic.src_bunit) as src_bunit
  from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.action=allowed (All_Traffic.dest_ip=10.0.0.0/8 OR All_Traffic.dest_ip=172.16.0.0/12 OR All_Traffic.dest_ip=192.168.0.0/16)
    (All_Traffic.dest_port=8009 OR All_Traffic.dest_port=9000 OR All_Traffic.dest_port=3306 OR All_Traffic.dest_port=5432
     OR All_Traffic.dest_port=1433 OR All_Traffic.dest_port=1521 OR All_Traffic.dest_port=27017 OR All_Traffic.dest_port=6379
     OR All_Traffic.dest_port=11211 OR All_Traffic.dest_port=9200 OR All_Traffic.dest_port=9300 OR All_Traffic.dest_port=5601
     OR All_Traffic.dest_port=5672 OR All_Traffic.dest_port=15672 OR All_Traffic.dest_port=9092 OR All_Traffic.dest_port=2181
     OR All_Traffic.dest_port=2375 OR All_Traffic.dest_port=2376 OR All_Traffic.dest_port=6443 OR All_Traffic.dest_port=10250
     OR All_Traffic.dest_port=2379 OR All_Traffic.dest_port=8500 OR All_Traffic.dest_port=8200 OR All_Traffic.dest_port=9090
     OR All_Traffic.dest_port=3000 OR All_Traffic.dest_port=8161 OR All_Traffic.dest_port=61616 OR All_Traffic.dest_port=7001
     OR All_Traffic.dest_port=4848 OR All_Traffic.dest_port=9990 OR All_Traffic.dest_port=8983 OR All_Traffic.dest_port=50070
     OR All_Traffic.dest_port=873 OR All_Traffic.dest_port=5900 OR All_Traffic.dest_port=5985 OR All_Traffic.dest_port=5986
     OR All_Traffic.dest_port=10000 OR All_Traffic.dest_port=2082 OR All_Traffic.dest_port=2083 OR All_Traffic.dest_port=8089)
  by All_Traffic.dest_ip All_Traffic.dest_bunit All_Traffic.dest_port
| rename All_Traffic.* as *
| eval tech=case(
    dest_port=8009,"Tomcat AJP connector (Ghostcat if reachable)",
    dest_port=9000,"PHP-FPM FastCGI (code execution if reachable) / SonarQube / Portainer",
    dest_port=3306,"MySQL / MariaDB", dest_port=5432,"PostgreSQL", dest_port=1433,"SQL Server", dest_port=1521,"Oracle DB",
    dest_port=27017,"MongoDB", dest_port=6379,"Redis", dest_port=11211,"memcached",
    dest_port=9200 OR dest_port=9300,"Elasticsearch", dest_port=5601,"Kibana",
    dest_port=5672 OR dest_port=15672,"RabbitMQ", dest_port=9092,"Kafka", dest_port=2181,"ZooKeeper",
    dest_port=2375 OR dest_port=2376,"Docker API", dest_port=6443,"Kubernetes API", dest_port=10250,"kubelet",
    dest_port=2379,"etcd", dest_port=8500,"Consul", dest_port=8200,"Vault", dest_port=9090,"Prometheus",
    dest_port=3000,"Grafana / Node dev server", dest_port=8161 OR dest_port=61616,"ActiveMQ",
    dest_port=7001,"WebLogic", dest_port=4848,"GlassFish admin", dest_port=9990,"WildFly admin",
    dest_port=8983,"Solr", dest_port=50070,"Hadoop NameNode", dest_port=873,"rsync", dest_port=5900,"VNC",
    dest_port=5985 OR dest_port=5986,"WinRM", dest_port=10000,"Webmin", dest_port=2082 OR dest_port=2083,"cPanel",
    dest_port=8089,"Splunk management")
| eval other_units=mvfilter(src_bunit!=dest_bunit)
| sort tech dest_ip
```
AJP (8009), PHP-FPM (9000), Redis, memcached, Docker API and etcd should be reachable
only from the web or application server next to them. `other_units` filled = reachable
from other business units; add `NOT (All_Traffic.src_ip=10.0.0.0/8 OR ...)` to see what is
reachable from outside. If your model uses `src` / `dest` instead of `src_ip` / `dest_ip`,
rename the fields.

## F2. Certificates: products that still use their default certificate

```spl
| tstats summariesonly=t count min(_time) as first max(_time) as last
  from datamodel=Certificates.All_Certificates
  by All_Certificates.dest All_Certificates.dest_port All_Certificates.SSL.ssl_subject_common_name All_Certificates.SSL.ssl_issuer_common_name All_Certificates.SSL.ssl_end_time fillnull_value="-"
| rename All_Certificates.SSL.* as *, All_Certificates.* as *
| eval cn=lower(ssl_subject_common_name)
| eval product=case(
    match(cn,"kubernetes ingress controller fake"),"Kubernetes ingress-nginx (no certificate configured)",
    match(cn,"traefik default cert"),"Traefik",
    match(cn,"fortigate|fortinet"),"FortiGate",
    match(cn,"sophos"),"Sophos",
    match(cn,"pfsense|opnsense"),"pfSense / OPNsense",
    match(cn,"mikrotik|routeros"),"MikroTik",
    match(cn,"ubnt|unifi"),"Ubiquiti",
    match(cn,"synology"),"Synology",
    match(cn,"qnap"),"QNAP",
    match(cn,"idrac|ilo|imm|bmc|supermicro"),"server management controller",
    match(cn,"vmware|esxi|vcenter"),"VMware",
    match(cn,"proxmox|pve"),"Proxmox",
    match(cn,"plesk|cpanel|webmin|parallels"),"hosting control panel",
    match(cn,"tomcat"),"Tomcat default keystore",
    match(cn,"splunkserver|splunkweb"),"Splunk default certificate",
    match(cn,"portainer|rancher|jenkins|gitlab|grafana|zabbix"),"admin tool: ".cn,
    match(cn,"^(localhost|localhost\.localdomain|example\.com|test|server|default|ubuntu|debian)$"),"placeholder certificate",
    true(),null())
| eval problem=mvappend(
    if(ssl_subject_common_name=ssl_issuer_common_name,"self-signed",null()),
    if(isnum(ssl_end_time) AND ssl_end_time<now(),"expired",null()),
    if(isnum(ssl_end_time) AND ssl_end_time>=now() AND ssl_end_time<relative_time(now(),"+30d"),"expires within 30 days",null()))
| where isnotnull(product) OR isnotnull(problem)
| convert ctime(first) ctime(last) | sort product dest
```
The default certificate name identifies the product even when everything else is
encrypted. This is the HTTPS counterpart of the banner inventory in A1.1.

## F3. Intrusion_Detection: technology named by IDS signatures

```spl
| tstats summariesonly=t count dc(IDS_Attacks.src) as sources values(IDS_Attacks.signature) as signature
  from datamodel=Intrusion_Detection.IDS_Attacks
  where (IDS_Attacks.signature="*Tomcat*" OR IDS_Attacks.signature="*Apache*" OR IDS_Attacks.signature="*nginx*" OR IDS_Attacks.signature="*PHP*"
     OR IDS_Attacks.signature="*Laravel*" OR IDS_Attacks.signature="*WordPress*" OR IDS_Attacks.signature="*Drupal*" OR IDS_Attacks.signature="*Joomla*"
     OR IDS_Attacks.signature="*Struts*" OR IDS_Attacks.signature="*Spring*" OR IDS_Attacks.signature="*Log4j*" OR IDS_Attacks.signature="*IIS*"
     OR IDS_Attacks.signature="*Exchange*" OR IDS_Attacks.signature="*Jenkins*" OR IDS_Attacks.signature="*Confluence*" OR IDS_Attacks.signature="*WebLogic*"
     OR IDS_Attacks.signature="*ThinkPHP*" OR IDS_Attacks.signature="*phpMyAdmin*" OR IDS_Attacks.signature="*Node*" OR IDS_Attacks.signature="*Django*")
  by IDS_Attacks.dest IDS_Attacks.dest_port
| rename IDS_Attacks.* as *
| eval all=lower(mvjoin(signature," | "))
| eval tech_targeted=mvappend(
    if(match(all,"tomcat"),"Tomcat",null()), if(match(all,"apache"),"Apache",null()), if(match(all,"nginx"),"nginx",null()),
    if(match(all,"laravel"),"Laravel",null()), if(match(all,"thinkphp"),"ThinkPHP",null()), if(match(all,"\bphp"),"PHP",null()),
    if(match(all,"wordpress"),"WordPress",null()), if(match(all,"drupal"),"Drupal",null()), if(match(all,"joomla"),"Joomla",null()),
    if(match(all,"struts"),"Struts",null()), if(match(all,"spring"),"Spring",null()), if(match(all,"log4j"),"Log4j",null()),
    if(match(all,"\biis\b"),"IIS",null()), if(match(all,"exchange"),"Exchange",null()), if(match(all,"jenkins"),"Jenkins",null()),
    if(match(all,"confluence"),"Confluence",null()), if(match(all,"weblogic"),"WebLogic",null()))
| eval signature=mvindex(signature,0,4)
| table dest dest_port tech_targeted sources count signature | sort - count
```
Compare `tech_targeted` with what the server really runs (A1, E1). Attacks for a
technology the server has are the ones to read; the rest is background noise.

## F4. One IP, every data model

```spl
| tstats summariesonly=t count values(Web.site) as detail from datamodel=Web.Web where Web.dest_ip="<IP>" by Web.dest_port
| eval source="Web: serves", key=tostring('Web.dest_port') | fields source key count detail
| append [| tstats summariesonly=t count values(Web.http_user_agent) as detail from datamodel=Web.Web where Web.src_ip="<IP>" by Web.site
          | sort - count | head 20 | eval source="Web: visits", key='Web.site' | fields source key count detail]
| append [| tstats summariesonly=t count from datamodel=Network_Resolution.DNS where DNS.src="<IP>" by DNS.query
          | sort - count | head 20 | eval source="DNS: asks", key='DNS.query' | fields source key count]
| append [| tstats summariesonly=t count values(DNS.src) as detail from datamodel=Network_Resolution.DNS where DNS.host_addr="<IP>" by DNS.query
          | eval source="DNS: named as", key='DNS.query' | fields source key count detail]
| append [| tstats summariesonly=t count values(Malware_Attacks.action) as detail from datamodel=Malware.Malware_Attacks where Malware_Attacks.dest="<IP>" by Malware_Attacks.signature
          | eval source="Malware", key='Malware_Attacks.signature' | fields source key count detail]
| append [| tstats summariesonly=t count values(Vulnerabilities.cve) as detail from datamodel=Vulnerabilities.Vulnerabilities where Vulnerabilities.dest="<IP>" by Vulnerabilities.signature Vulnerabilities.severity
          | eval source="Vulnerability (".'Vulnerabilities.severity'.")", key='Vulnerabilities.signature' | fields source key count detail]
| append [| tstats summariesonly=t count values(All_Email.subject) as detail from datamodel=Email.All_Email where All_Email.src="<IP>" by All_Email.src_user
          | eval source="Email: sends as", key='All_Email.src_user' | fields source key count detail]
| eval detail=mvindex(detail,0,4)
| table source key count detail
```
Replace `<IP>` seven times. One table: what the host serves, visits, asks DNS for, which
names point to it, its malware, its vulnerabilities and the mail it sends.

---

# What to schedule

| Search | Schedule | Alert when |
|---|---|---|
| A1.1, A1.2, A1.3 technology inventory | weekly | new technology on a server |
| A2.1 - A2.4 technology attacks | hourly | `answered=yes` |
| A3.1 timed SQL injection | hourly | `CONFIRMED` |
| A3.2 upload then execute | hourly | any row |
| A3.5 SSRF that worked | hourly | any row |
| A3.7 new unit pairs, A3.8 new listeners | daily | any new row |
| B1.1 remote access tools | daily | `REMOTE ACCESS TOOL` on a server |
| B1.5 dangling CNAME | daily | `NO ADDRESS RETURNED` on your domain |
| B2.1 rebinding, B2.2 resolver bypass | daily | any new host |
| B2.3 PTR sweep | 10 min | `ptr_names>=100` |
| B3.1 unresolved Host headers | daily | any row |
| C1 not stopped, C2 reinfection | hourly / daily | any row |
| C5, C6 malware in web folders and its callers | hourly | any row |
| D1, D5 attachments, links and clicks | hourly | `posted_data=YES` |
| D6, D7 mail exfiltration, spam burst | daily / hourly | any row |
| E2 exposed and vulnerable | weekly | new host in the list |
| E3 attacked and vulnerable | hourly | `ATTACKED AND VULNERABLE` |
| E4 scan gap | weekly | `never scanned` |
