use std::time::{Duration, Instant};

use crate::config::HttpsRecordRule;
use crate::dns::*;
use crate::middleware::Next;

pub struct RuleZoneProvider;

impl RuleZoneProvider {
    pub fn new() -> Self {
        Self
    }

    pub async fn lookup(
        &self,
        ctx: &mut DnsContext,
        req: &DnsRequest,
        next: Next<'_, DnsContext, DnsRequest, DnsResponse, DnsError>,
    ) -> Result<Option<DnsResponse>, DnsError> {
        match req.query().query_type() {
            RecordType::SRV => {
                if let Some(srv) = ctx.domain_rule.get_ref(|r| r.srv.as_ref()) {
                    let ttl = crate::dns::local_reply_ttl(ctx);
                    let query = req.query().original().to_owned();
                    let record =
                        Record::from_rdata(query.name().clone(), ttl, RData::SRV(srv.clone()));
                    return Ok(Some(DnsResponse::new_with_deadline(
                        query,
                        vec![record],
                        Instant::now() + Duration::from_secs(ttl as u64),
                    )));
                }
            }
            RecordType::HTTPS => {
                if let Some(https_rule) = ctx.domain_rule.get_ref(|r| r.https.as_ref()) {
                    match https_rule {
                        HttpsRecordRule::Ignore => (),
                        HttpsRecordRule::SOA => {
                            use crate::libdns::proto::op::ResponseCode;
                            let ttl = crate::dns::local_reply_ttl(ctx);
                            let query = req.query().original().to_owned();
                            let name = query.name().clone();
                            let mut resp = DnsResponse::empty();
                            resp.add_query(query);
                            resp.set_response_code(ResponseCode::NoError);
                            resp.add_authority(crate::dns::forge_soa_record(name, ttl));
                            return Ok(Some(resp));
                        }
                        HttpsRecordRule::Filter {
                            no_ipv4_hint,
                            no_ipv6_hint,
                        } => {
                            use crate::libdns::proto::rr::rdata::{SVCB, svcb::SvcParamKey};
                            let no_ipv4_hint = *no_ipv4_hint;
                            let no_ipv6_hint = *no_ipv6_hint;

                            let mut lookup = next.run(ctx, req).await?;
                            for record in lookup.answers_mut() {
                                if let Some(https) = record.data_mut().as_https_mut() {
                                    let svc_params = https
                                        .svc_params()
                                        .iter()
                                        .filter(|(k, _)| match k {
                                            SvcParamKey::Ipv4Hint => !no_ipv4_hint,
                                            SvcParamKey::Ipv6Hint => !no_ipv6_hint,
                                            _ => true,
                                        })
                                        .cloned()
                                        .collect();

                                    https.0 = SVCB::new(
                                        https.svc_priority(),
                                        https.target_name().clone(),
                                        svc_params,
                                    );
                                }
                            }
                            return Ok(Some(lookup));
                        }
                        HttpsRecordRule::RecordData(https) => {
                            let ttl = crate::dns::local_reply_ttl(ctx);
                            let query = req.query().original().to_owned();
                            let record = Record::from_rdata(
                                query.name().clone(),
                                ttl,
                                RData::HTTPS(https.clone()),
                            );
                            return Ok(Some(DnsResponse::new_with_deadline(
                                query,
                                vec![record],
                                Instant::now() + Duration::from_secs(ttl as u64),
                            )));
                        }
                    }
                }
            }
            _ => (),
        }

        Ok(None)
    }
}
