# Provider coverage: ours vs the public catalogues

> Generated snapshot — regenerate it rather than editing the numbers. The registry
> has grown past what this table records: **120** detector types with **43** read-only
> verifiers as of the 2026-10 gap-closing batch (`AGENTS.md` carries the current
> figures, and `internal/secrets/testdata/bench_self.csv` asserts its own row count).

* our detector types: **92**
* gitleaks rules: **222** across **150** providers
* trufflehog detectors: **890** across **889** providers
* providers we cover at all: **36**
* gitleaks providers we do not cover: **114**
* trufflehog providers we do not cover: **846**

## Our types

```
access_token
age_secret_key
anthropic_api_key
api_key
atlassian_api_token
auth_token
aws_access_key_id
aws_secret_access_key
bearer_token
bitbucket_client_id
bitbucket_client_secret
bot_token
brevo_api_key
client_secret
cloudflare_api_key
cloudflare_zone_id
credential_context_string
credential_in_url
database_url
datadog_access_token
datadog_api_key
db_password
digitalocean_token
discord_bot_token
discord_webhook_url
env_fallback_secret
firebase_api_key
github_fine_grained_pat
github_token
gitlab_routable_pat
gitlab_token
google_api_key
google_maps_api_key
google_oauth_client_secret
google_service_account
heroku_api_key
high_entropy_string
http_basic_auth_header
hubspot_api_key
huggingface_token
intercom_api_key
jdbc_password
jwt
k8s_sa_token
linear_api_key
linear_client_secret
mailchimp_api_key
mailgun_api_key
mandrill_api_key
mapbox_secret_token
microsoft_teams_webhook
mongodb_password
mysql_password
newrelic_license_key
notion_api_token
npm_token
npmrc_auth_token
openai_api_key
pagerduty_token
password
postgres_password
private_key
private_key_pem
razorpay_key_secret
recaptcha_secret
redis_password
refresh_token
resend_token
secret_key
sendgrid_api_key
sensitive_call_arg
sentry_auth_token
sentry_dsn
shopify_access_token
slack_app_token
slack_token
slack_webhook
square_access_token
ssh_private_key
ssh_private_key_pem
stripe_publishable_key
stripe_publishable_key_test
stripe_restricted_key
stripe_secret_key
stripe_secret_key_test
stripe_webhook_secret
telegram_bot_token
twilio_account_sid
twilio_api_key
twilio_auth_token
vault_token
youtube_api_key
```

## Gitleaks providers we do not cover at all

Provider — the rules it carries (from the local gitleaks.toml).

### 1password
* **1password-secret-key** — `\bA3-[A-Z0-9]{6}-(?:(?:[A-Z0-9]{11})|(?:[A-Z0-9]{6}-[A-Z0-9]{5}))-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}\b`  (keywords: a3-)
* **1password-service-account-token** — `ops_eyJ[a-zA-Z0-9+/]{250,}={0,3}`  (keywords: ops_)

### adafruit
* **adafruit-api-key** — `(?i)[\w.-]{0,50}?(?:adafruit)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9_-]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: adafruit)

### adobe
* **adobe-client-id** — `(?i)[\w.-]{0,50}?(?:adobe)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: adobe)
* **adobe-client-secret** — `\b(p8e-(?i)[a-z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: p8e-)

### airtable
* **airtable-api-key** — `(?i)[\w.-]{0,50}?(?:airtable)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{17})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: airtable)

### airtable_personnal
* **airtable-personnal-access-token** — `\b(pat[[:alnum:]]{14}\.[a-f0-9]{64})\b`  (keywords: airtable)

### algolia
* **algolia-api-key** — `(?i)[\w.-]{0,50}?(?:algolia)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: algolia)

### alibaba
* **alibaba-access-key-id** — `\b(LTAI(?i)[a-z0-9]{20})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: ltai)
* **alibaba-secret-key** — `(?i)[\w.-]{0,50}?(?:alibaba)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{30})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: alibaba)

### artifactory
* **artifactory-api-key** — `\bAKCp[A-Za-z0-9]{69}\b`  (keywords: akcp)

### artifactory_reference
* **artifactory-reference-token** — `\bcmVmd[A-Za-z0-9]{59}\b`  (keywords: cmvmd)

### asana
* **asana-client-id** — `(?i)[\w.-]{0,50}?(?:asana)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9]{16})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: asana)
* **asana-client-secret** — `(?i)[\w.-]{0,50}?(?:asana)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: asana)

### authress
* **authress-service-client-access-key** — `\b((?:sc|ext|scauth|authress)_(?i)[a-z0-9]{5,30}\.[a-z0-9]{4,6}\.(?-i:acc)[_-][a-z0-9-]{10,32}\.[a-z0-9+/_=-]{30,120})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: sc_, ext_, scauth_, authress_)

### aws_amazon_bedrock
* **aws-amazon-bedrock-api-key-long-lived** — `\b(ABSK[A-Za-z0-9+/]{109,269}={0,2})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: absk)
* **aws-amazon-bedrock-api-key-short-lived** — `bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t`  (keywords: bedrock-api-key-)

### azure_ad
* **azure-ad-client-secret** — `(?:^|[\\'"\x60\s>=:(,)])([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{31,34})(?:$|[\\'"\x60\s<),])`  (keywords: q~)

### beamer
* **beamer-api-token** — `(?i)[\w.-]{0,50}?(?:beamer)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(b_[a-z0-9=_\-]{44})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: beamer)

### bittrex
* **bittrex-access-key** — `(?i)[\w.-]{0,50}?(?:bittrex)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: bittrex)
* **bittrex-secret-key** — `(?i)[\w.-]{0,50}?(?:bittrex)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: bittrex)

### cisco_meraki
* **cisco-meraki-api-key** — `[\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:(?-i:[Mm]eraki|MERAKI))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{40})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: meraki)

### clickhouse
* **clickhouse-cloud-api-secret-key** — `\b(4b1d[A-Za-z0-9]{38})\b`  (keywords: 4b1d)

### clojars
* **clojars-api-token** — `(?i)CLOJARS_[a-z0-9]{60}`  (keywords: clojars_)

### codecov
* **codecov-access-token** — `(?i)[\w.-]{0,50}?(?:codecov)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: codecov)

### cohere
* **cohere-api-token** — `[\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:cohere|CO_API_KEY)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-zA-Z0-9]{40})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: cohere, co_api_key)

### coinbase
* **coinbase-access-token** — `(?i)[\w.-]{0,50}?(?:coinbase)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9_-]{64})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: coinbase)

### confluent
* **confluent-access-token** — `(?i)[\w.-]{0,50}?(?:confluent)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{16})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: confluent)
* **confluent-secret-key** — `(?i)[\w.-]{0,50}?(?:confluent)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{64})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: confluent)

### contentful_delivery
* **contentful-delivery-api-token** — `(?i)[\w.-]{0,50}?(?:contentful)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9=_\-]{43})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: contentful)

### curl
* **curl-auth-header** — `\bcurl\b(?:.*?|.*?(?:[\r\n]{1,2}.*?){1,5})[ \t\n\r](?:-H|--header)(?:=|[ \t]{0,5})(?:"(?i)(?:Authorization:[ \t]{0,5}(?:Basic[ \t]([a-z0-9+/]{8,}={0,3})|(?:Bearer|(?:Api-)?Token)[ \t]([\w=~@.+/-]{8,})|([\w=~@.+/-]{8,}))|(?:(?:X-(?:[a-z]+-)? …`  (keywords: curl)
* **curl-auth-user** — `\bcurl\b(?:.*|.*(?:[\r\n]{1,2}.*){1,5})[ \t\n\r](?:-u|--user)(?:=|[ \t]{0,5})("(:[^"]{3,}|[^:"]{3,}:|[^:"]{3,}:[^"]{3,})"|'([^:']{3,}:[^']{3,})'|((?:"[^"]{3,}"|'[^']{3,}'|[\w$@.-]+):(?:"[^"]{3,}"|'[^']{3,}'|[\w${}@.-]+)))(?:\s|\z)`  (keywords: curl)

### databricks
* **databricks-api-token** — `\b(dapi[a-f0-9]{32}(?:-\d)?)(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: dapi)

### defined_networking
* **defined-networking-api-token** — `(?i)[\w.-]{0,50}?(?:dnkey)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(dnkey-[a-z0-9=_\-]{26}-[a-z0-9=_\-]{52})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: dnkey)

### doppler
* **doppler-api-token** — `dp\.pt\.(?i)[a-z0-9]{43}`  (keywords: dp.pt.)

### droneci
* **droneci-access-token** — `(?i)[\w.-]{0,50}?(?:droneci)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: droneci)

### dropbox
* **dropbox-api-token** — `(?i)[\w.-]{0,50}?(?:dropbox)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{15})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: dropbox)
* **dropbox-long-lived-api-token** — `(?i)[\w.-]{0,50}?(?:dropbox)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{11}(AAAAAAAAAA)[a-z0-9\-_=]{43})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: dropbox)
* **dropbox-short-lived-api-token** — `(?i)[\w.-]{0,50}?(?:dropbox)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(sl\.[a-z0-9\-=_]{135})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: dropbox)

### duffel
* **duffel-api-token** — `duffel_(?:test|live)_(?i)[a-z0-9_\-=]{43}`  (keywords: duffel_)

### dynatrace
* **dynatrace-api-token** — `dt0c01\.(?i)[a-z0-9]{24}\.[a-z0-9]{64}`  (keywords: dt0c01.)

### easypost
* **easypost-api-token** — `\bEZAK(?i)[a-z0-9]{54}\b`  (keywords: ezak)

### easypost_test
* **easypost-test-api-token** — `\bEZTK(?i)[a-z0-9]{54}\b`  (keywords: eztk)

### etsy
* **etsy-access-token** — `(?i)[\w.-]{0,50}?(?:(?-i:ETSY|[Ee]tsy))(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{24})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: etsy)

### facebook
* **facebook-access-token** — `(?i)\b(\d{15,16}(\||%)[0-9a-z\-_]{27,40})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: facebook)
* **facebook-secret** — `(?i)[\w.-]{0,50}?(?:facebook)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: facebook)

### facebook_page
* **facebook-page-access-token** — `\b(EAA[MC](?i)[a-z0-9]{100,})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: eaam, eaac)

### fastly
* **fastly-api-token** — `(?i)[\w.-]{0,50}?(?:fastly)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9=_\-]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: fastly)

### finicity
* **finicity-api-token** — `(?i)[\w.-]{0,50}?(?:finicity)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: finicity)
* **finicity-client-secret** — `(?i)[\w.-]{0,50}?(?:finicity)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{20})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: finicity)

### finnhub
* **finnhub-access-token** — `(?i)[\w.-]{0,50}?(?:finnhub)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{20})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: finnhub)

### flickr
* **flickr-access-token** — `(?i)[\w.-]{0,50}?(?:flickr)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: flickr)

### flutterwave
* **flutterwave-public-key** — `FLWPUBK_TEST-(?i)[a-h0-9]{32}-X`  (keywords: flwpubk_test)
* **flutterwave-secret-key** — `FLWSECK_TEST-(?i)[a-h0-9]{32}-X`  (keywords: flwseck_test)

### flutterwave_encryption
* **flutterwave-encryption-key** — `FLWSECK_TEST-(?i)[a-h0-9]{12}`  (keywords: flwseck_test)

### flyio
* **flyio-access-token** — `\b((?:fo1_[\w-]{43}|fm1[ar]_[a-zA-Z0-9+\/]{100,}={0,3}|fm2_[a-zA-Z0-9+\/]{100,}={0,3}))(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: fo1_, fm1, fm2_)

### frameio
* **frameio-api-token** — `fio-u-(?i)[a-z0-9\-_=]{64}`  (keywords: fio-u-)

### freemius
* **freemius-secret-key** — `(?i)["']secret_key["']\s*=>\s*["'](sk_[\S]{29})["']`  (keywords: secret_key)

### freshbooks
* **freshbooks-access-token** — `(?i)[\w.-]{0,50}?(?:freshbooks)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{64})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: freshbooks)

### gcp
* **gcp-api-key** — `\b(AIza[\w-]{35})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: aiza)

### generic
* **generic-api-key** — `(?i)[\w.-]{0,50}?(?:access|auth|(?-i:[Aa]pi|API)|credential|creds|key|passw(?:or)?d|secret|token)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([\w.=-]{10,150}|[a-z0-9][a-z0-9+/]{11,}={0,3})(?:[\x60'"\s;]|\\[n …`  (keywords: access, api, auth, key, credential, creds)

### gitlab_cicd_job
* **gitlab-cicd-job-token** — `glcbt-[0-9a-zA-Z]{1,5}_[0-9a-zA-Z_-]{20}`  (keywords: glcbt-)

### gitlab_feature_flag
* **gitlab-feature-flag-client-token** — `glffct-[0-9a-zA-Z_\-]{20}`  (keywords: glffct-)

### gitlab_incoming
* **gitlab-incoming-mail-token** — `glimt-[0-9a-zA-Z_\-]{25}`  (keywords: glimt-)

### gitlab_kubernetes
* **gitlab-kubernetes-agent-token** — `glagent-[0-9a-zA-Z_\-]{50}`  (keywords: glagent-)

### gitlab_ptt
* **gitlab-ptt** — `glptt-[0-9a-f]{40}`  (keywords: glptt-)

### gitlab_rrt
* **gitlab-rrt** — `GR1348941[\w-]{20}`  (keywords: gr1348941)

### gitter
* **gitter-access-token** — `(?i)[\w.-]{0,50}?(?:gitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9_-]{40})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: gitter)

### gocardless
* **gocardless-api-token** — `(?i)[\w.-]{0,50}?(?:gocardless)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(live_(?i)[a-z0-9\-_=]{40})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: live_, gocardless)

### grafana
* **grafana-api-key** — `(?i)\b(eyJrIjoi[A-Za-z0-9]{70,400}={0,3})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: eyjrijoi)
* **grafana-cloud-api-token** — `(?i)\b(glc_[A-Za-z0-9+/]{32,400}={0,3})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: glc_)
* **grafana-service-account-token** — `(?i)\b(glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: glsa_)

### harness
* **harness-api-key** — `(?:pat|sat)\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9]{24}\.[a-zA-Z0-9]{20}`  (keywords: pat., sat.)

### hashicorp_tf
* **hashicorp-tf-api-token** — `(?i)[a-z0-9]{14}\.(?-i:atlasv1)\.[a-z0-9\-_=]{60,70}`  (keywords: atlasv1)
* **hashicorp-tf-password** — `(?i)[\w.-]{0,50}?(?:administrator_login_password|password)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}("[a-z0-9=_\-]{8,20}")(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: administrator_login_password, password)

### infracost
* **infracost-api-token** — `\b(ico-[a-zA-Z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: ico-)

### intra42
* **intra42-client-secret** — `\b(s-s4t2(?:ud|af)-(?i)[abcdef0123456789]{64})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: intra, s-s4t2ud-, s-s4t2af-)

### jfrog
* **jfrog-api-key** — `(?i)[\w.-]{0,50}?(?:jfrog|artifactory|bintray|xray)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{73})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: jfrog, artifactory, bintray, xray)
* **jfrog-identity-token** — `(?i)[\w.-]{0,50}?(?:jfrog|artifactory|bintray|xray)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{64})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: jfrog, artifactory, bintray, xray)

### jwt_base64
* **jwt-base64** — `\bZXlK(?:(?P<alg>aGJHY2lPaU)|(?P<apu>aGNIVWlPaU)|(?P<apv>aGNIWWlPaU)|(?P<aud>aGRXUWlPaU)|(?P<b64>aU5qUWlP)|(?P<crit>amNtbDBJanBi)|(?P<cty>amRIa2lPaU)|(?P<epk>bGNHc2lPbn)|(?P<enc>bGJtTWlPaU)|(?P<jku>cWEzVWlPaU)|(?P<jwk>cWQyc2lPb)|(?P<iss>cGM …`  (keywords: zxlk)

### kraken
* **kraken-access-token** — `(?i)[\w.-]{0,50}?(?:kraken)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9\/=_\+\-]{80,90})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: kraken)

### kubernetes
* **kubernetes-secret-yaml** — `(?i)(?:\bkind:[ \t]*["']?\bsecret\b["']?(?s:.){0,200}?\bdata:(?s:.){0,100}?\s+([\w.-]+:(?:[ \t]*(?:\||>[-+]?)\s+)?[ \t]*(?:["']?[a-z0-9+/]{10,}={0,3}["']?|\{\{[ \t\w"|$:=,.-]+}}|""|''))|\bdata:(?s:.){0,100}?\s+([\w.-]+:(?:[ \t]*(?:\||>[-+]? …`  (keywords: secret)

### kucoin
* **kucoin-access-token** — `(?i)[\w.-]{0,50}?(?:kucoin)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{24})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: kucoin)
* **kucoin-secret-key** — `(?i)[\w.-]{0,50}?(?:kucoin)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: kucoin)

### launchdarkly
* **launchdarkly-access-token** — `(?i)[\w.-]{0,50}?(?:launchdarkly)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9=_\-]{40})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: launchdarkly)

### linkedin
* **linkedin-client-id** — `(?i)[\w.-]{0,50}?(?:linked[_-]?in)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{14})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: linkedin, linked_in, linked-in)
* **linkedin-client-secret** — `(?i)[\w.-]{0,50}?(?:linked[_-]?in)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{16})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: linkedin, linked_in, linked-in)

### lob
* **lob-api-key** — `(?i)[\w.-]{0,50}?(?:lob)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}((live|test)_[a-f0-9]{35})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: test_, live_)

### lob_pub
* **lob-pub-api-key** — `(?i)[\w.-]{0,50}?(?:lob)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}((test|live)_pub_[a-f0-9]{31})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: test_pub, live_pub, _pub)

### looker
* **looker-client-id** — `(?i)[\w.-]{0,50}?(?:looker)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{20})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: looker)
* **looker-client-secret** — `(?i)[\w.-]{0,50}?(?:looker)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{24})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: looker)

### mattermost
* **mattermost-access-token** — `(?i)[\w.-]{0,50}?(?:mattermost)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{26})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: mattermost)

### maxmind
* **maxmind-license-key** — `\b([A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk)(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: _mmk)

### messagebird
* **messagebird-api-token** — `(?i)[\w.-]{0,50}?(?:message[_-]?bird)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{25})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: messagebird, message-bird, message_bird)
* **messagebird-client-id** — `(?i)[\w.-]{0,50}?(?:message[_-]?bird)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: messagebird, message-bird, message_bird)

### netlify
* **netlify-access-token** — `(?i)[\w.-]{0,50}?(?:netlify)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9=_\-]{40,46})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: netlify)

### nuget_config
* **nuget-config-password** — `(?i)<add key=\"(?:(?:ClearText)?Password)\"\s*value=\"(.{8,})\"\s*/>`  (keywords: <add key=)

### nytimes
* **nytimes-access-token** — `(?i)[\w.-]{0,50}?(?:nytimes|new-york-times,|newyorktimes)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9=_\-]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: nytimes, new-york-times, newyorktimes)

### octopus
* **octopus-deploy-api-key** — `\b(API-[A-Z0-9]{26})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: api-)

### okta
* **okta-access-token** — `[\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:(?-i:[Oo]kta|OKTA))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(00[\w=\-]{40})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: okta)

### openshift
* **openshift-user-token** — `\b(sha256~[\w-]{43})(?:[^\w-]|\z)`  (keywords: sha256~)

### perplexity
* **perplexity-api-key** — `\b(pplx-[a-zA-Z0-9]{48})(?:[\x60'"\s;]|\\[nr]|$|\b)`  (keywords: pplx-)

### pkcs12_file
* **pkcs12-file** — ``

### plaid
* **plaid-api-token** — `(?i)[\w.-]{0,50}?(?:plaid)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(access-(?:sandbox|development|production)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: plaid)
* **plaid-client-id** — `(?i)[\w.-]{0,50}?(?:plaid)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{24})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: plaid)
* **plaid-secret-key** — `(?i)[\w.-]{0,50}?(?:plaid)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{30})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: plaid)

### planetscale
* **planetscale-api-token** — `\b(pscale_tkn_(?i)[\w=\.-]{32,64})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: pscale_tkn_)
* **planetscale-oauth-token** — `\b(pscale_oauth_[\w=\.-]{32,64})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: pscale_oauth_)
* **planetscale-password** — `(?i)\b(pscale_pw_(?i)[\w=\.-]{32,64})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: pscale_pw_)

### postman
* **postman-api-token** — `\b(PMAK-(?i)[a-f0-9]{24}\-[a-f0-9]{34})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: pmak-)

### prefect
* **prefect-api-token** — `\b(pnu_[a-zA-Z0-9]{36})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: pnu_)

### privateai
* **privateai-api-token** — `[\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:private[_-]?ai)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{32})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: privateai, private_ai, private-ai)

### pulumi
* **pulumi-api-token** — `\b(pul-[a-f0-9]{40})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: pul-)

### pypi_upload
* **pypi-upload-token** — `pypi-AgEIcHlwaS5vcmc[\w-]{50,1000}`  (keywords: pypi-ageichlwas5vcmc)

### rapidapi
* **rapidapi-access-token** — `(?i)[\w.-]{0,50}?(?:rapidapi)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9_-]{50})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: rapidapi)

### readme
* **readme-api-token** — `\b(rdme_[a-z0-9]{70})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: rdme_)

### rubygems
* **rubygems-api-token** — `\b(rubygems_[a-f0-9]{48})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: rubygems_)

### scalingo
* **scalingo-api-token** — `\b(tk-us-[\w-]{48})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: tk-us-)

### sendbird
* **sendbird-access-id** — `(?i)[\w.-]{0,50}?(?:sendbird)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: sendbird)
* **sendbird-access-token** — `(?i)[\w.-]{0,50}?(?:sendbird)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{40})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: sendbird)

### sendinblue
* **sendinblue-api-token** — `\b(xkeysib-[a-f0-9]{64}\-(?i)[a-z0-9]{16})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: xkeysib-)

### settlemint
* **settlemint-application-access-token** — `\b(sm_aat_[a-zA-Z0-9]{16})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: sm_aat)
* **settlemint-personal-access-token** — `\b(sm_pat_[a-zA-Z0-9]{16})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: sm_pat)
* **settlemint-service-access-token** — `\b(sm_sat_[a-zA-Z0-9]{16})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: sm_sat)

### shippo
* **shippo-api-token** — `\b(shippo_(?:live|test)_[a-fA-F0-9]{40})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: shippo_)

### shopify_custom
* **shopify-custom-access-token** — `shpca_[a-fA-F0-9]{32}`  (keywords: shpca_)

### shopify_shared
* **shopify-shared-secret** — `shpss_[a-fA-F0-9]{32}`  (keywords: shpss_)

### sidekiq
* **sidekiq-secret** — `(?i)[\w.-]{0,50}?(?:BUNDLE_ENTERPRISE__CONTRIBSYS__COM|BUNDLE_GEMS__CONTRIBSYS__COM)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{8}:[a-f0-9]{8})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: bundle_enterprise__contribsys__com, bundle_gems__contribsys__com)
* **sidekiq-sensitive-url** — `(?i)\bhttps?://([a-f0-9]{8}:[a-f0-9]{8})@(?:gems.contribsys.com|enterprise.contribsys.com)(?:[\/|\#|\?|:]|$)`  (keywords: gems.contribsys.com, enterprise.contribsys.com)

### slack_bot
* **slack-bot-token** — `xoxb-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*`  (keywords: xoxb)

### slack_config
* **slack-config-access-token** — `(?i)xoxe.xox[bp]-\d-[A-Z0-9]{163,166}`  (keywords: xoxe.xoxb-, xoxe.xoxp-)
* **slack-config-refresh-token** — `(?i)xoxe-\d-[A-Z0-9]{146}`  (keywords: xoxe-)

### snyk
* **snyk-api-token** — `(?i)[\w.-]{0,50}?(?:snyk[_.-]?(?:(?:api|oauth)[_.-]?)?(?:key|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: snyk)

### sonar
* **sonar-api-token** — `(?i)[\w.-]{0,50}?(?:sonar[_.-]?(login|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}((?:squ_|sqp_|sqa_)?[a-z0-9=_\-]{40})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: sonar)

### sourcegraph
* **sourcegraph-access-token** — `(?i)\b(\b(sgp_(?:[a-fA-F0-9]{16}|local)_[a-fA-F0-9]{40}|sgp_[a-fA-F0-9]{40}|[a-fA-F0-9]{40})\b)(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: sgp_, sourcegraph)

### squarespace
* **squarespace-access-token** — `(?i)[\w.-]{0,50}?(?:squarespace)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: squarespace)

### sumologic
* **sumologic-access-id** — `[\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:(?-i:[Ss]umo|SUMO))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(su[a-zA-Z0-9]{12})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: sumo)
* **sumologic-access-token** — `(?i)[\w.-]{0,50}?(?:(?-i:[Ss]umo|SUMO))(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{64})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: sumo)

### travisci
* **travisci-access-token** — `(?i)[\w.-]{0,50}?(?:travis)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{22})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: travis)

### twitch
* **twitch-api-token** — `(?i)[\w.-]{0,50}?(?:twitch)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{30})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: twitch)

### twitter
* **twitter-access-secret** — `(?i)[\w.-]{0,50}?(?:twitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{45})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: twitter)
* **twitter-access-token** — `(?i)[\w.-]{0,50}?(?:twitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9]{15,25}-[a-zA-Z0-9]{20,40})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: twitter)
* **twitter-api-key** — `(?i)[\w.-]{0,50}?(?:twitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{25})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: twitter)
* **twitter-api-secret** — `(?i)[\w.-]{0,50}?(?:twitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{50})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: twitter)
* **twitter-bearer-token** — `(?i)[\w.-]{0,50}?(?:twitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(A{22}[a-zA-Z0-9%]{80,100})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: twitter)

### typeform
* **typeform-api-token** — `(?i)[\w.-]{0,50}?(?:typeform)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(tfp_[a-z0-9\-_\.=]{59})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: tfp_)

### yandex
* **yandex-access-token** — `(?i)[\w.-]{0,50}?(?:yandex)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(t1\.[A-Z0-9a-z_-]+[=]{0,2}\.[A-Z0-9a-z_-]{86}[=]{0,2})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: yandex)
* **yandex-api-key** — `(?i)[\w.-]{0,50}?(?:yandex)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(AQVN[A-Za-z0-9_\-]{35,38})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: yandex)

### yandex_aws
* **yandex-aws-access-token** — `(?i)[\w.-]{0,50}?(?:yandex)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(YC[a-zA-Z0-9_\-]{38})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: yandex)

### zendesk
* **zendesk-secret-key** — `(?i)[\w.-]{0,50}?(?:zendesk)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{40})(?:[\x60'"\s;]|\\[nr]|$)`  (keywords: zendesk)
