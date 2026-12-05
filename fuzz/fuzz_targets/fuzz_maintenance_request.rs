#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use rsigma_eval::{MaintenanceOrigin, MaintenanceSchedule, MaintenanceWindow};

#[derive(Debug)]
struct Input {
    id: String,
    rules: Vec<String>,
    group: Vec<(String, String)>,
    starts_at: Option<i64>,
    ends_at: Option<i64>,
    cron: Option<String>,
    duration: Option<u64>,
    timezone: Option<String>,
    comment: Option<String>,
    lo: i64,
    hi: i64,
}

impl<'a> Arbitrary<'a> for Input {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Input {
            id: u.arbitrary::<String>()?.chars().take(300).collect(),
            rules: u
                .arbitrary::<Vec<String>>()?
                .into_iter()
                .take(40)
                .map(|rule| rule.chars().take(300).collect())
                .collect(),
            group: u
                .arbitrary::<Vec<(String, String)>>()?
                .into_iter()
                .take(40)
                .map(|(field, value)| {
                    (
                        field.chars().take(300).collect(),
                        value.chars().take(300).collect(),
                    )
                })
                .collect(),
            starts_at: u.arbitrary::<Option<i64>>()?,
            ends_at: u.arbitrary::<Option<i64>>()?,
            cron: u.arbitrary::<Option<String>>()?,
            duration: u.arbitrary::<Option<u64>>()?,
            timezone: u.arbitrary::<Option<String>>()?,
            comment: u.arbitrary::<Option<String>>()?,
            lo: u.arbitrary::<i64>()?,
            hi: u.arbitrary::<i64>()?,
        })
    }
}

fn run(input: Input) {
    let schedule = match (input.cron, input.duration) {
        (Some(cron), Some(duration)) => Some(MaintenanceSchedule {
            cron,
            duration_secs: duration,
            timezone: input.timezone,
        }),
        _ => None,
    };
    let window = MaintenanceWindow {
        id: input.id,
        tenant: None,
        rules: input.rules,
        group: input.group,
        starts_at: input.starts_at,
        ends_at: input.ends_at,
        schedule,
        comment: input.comment,
        created_by: None,
        origin: MaintenanceOrigin::Api,
    };
    let _ = window.validate();
    let _ = window.overlap(input.lo, input.hi);
}

fuzz_target!(|input: Input| {
    run(input);
});
