//! Effective marking resolution over a bundle.

use std::collections::{HashMap, HashSet};

use crate::core::{IdentityId, MarkingDefinitionId};
use crate::model::Bundle;
use crate::model::common::{GranularMarking, ScoCommonProps, SdoSroCommonProps};
use crate::model::meta::{MarkingDefinition, MetaObject};
use crate::model::stix_object::StixObject;

use super::granular::selector_matches_target;
use super::statement::StatementMarking;
#[allow(deprecated)]
use super::tlp1::TlpV1Level;
use super::tlp2::{DisclosureContext, TlpV2Level};
use super::wire::{custom_created_by_ref, custom_granular_markings, custom_object_marking_refs};

const TLP2_EXTENSION_ID: &str = "extension-definition--60477d8d-78ac-1058-8160-d776f9386f83";

/// Resolved marking state for an object or property.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EffectiveMarking {
    /// Most restrictive TLP 2.0 level among applied markings, including the
    /// markings applied to those marking definitions.
    pub tlp_level: Option<TlpV2Level>,
    /// Statement marking texts applied.
    pub statement_markings: Vec<String>,
    /// RFC 5646 language tags from granular language markings.
    pub language_tags: Vec<String>,
    /// All marking-definition ids contributing to this resolution.
    pub all_marking_ids: Vec<MarkingDefinitionId>,
    /// Marking-definition refs, on the object or on a marking definition it
    /// uses, that neither the bundle nor the predefined TLP ids resolve.
    pub unresolved_marking_refs: Vec<MarkingDefinitionId>,
    /// Marking definitions that claim a TLP level, by the TLP 2.0 extension,
    /// a `tlp` definition, or a `TLP:` name, that is not a known level.
    pub unrecognized_tlp_refs: Vec<MarkingDefinitionId>,
    /// Entries of a custom object's `object_marking_refs` that are not
    /// marking-definition ids, and of its `granular_markings` that are not
    /// granular markings, as written. Parsing rejects both on typed objects.
    pub invalid_marking_refs: Vec<String>,
}

impl EffectiveMarking {
    /// True when every contributing marking resolved to a definition whose
    /// TLP level, if it claims one, is known, and every marking entry parsed.
    pub fn is_resolved(&self) -> bool {
        self.unresolved_marking_refs.is_empty()
            && self.unrecognized_tlp_refs.is_empty()
            && self.invalid_marking_refs.is_empty()
    }

    /// True if this marking permits disclosure in `context`.
    ///
    /// Always false while [`is_resolved`](Self::is_resolved) is false, since
    /// a marking that cannot be read may forbid the disclosure.
    pub fn permits_disclosure(&self, context: DisclosureContext) -> bool {
        self.is_resolved()
            && self
                .tlp_level
                .is_none_or(|level| level.permits_disclosure(context))
    }
}

/// What the definitions indexed under one marking-definition id say.
#[derive(Clone, Debug, Default)]
struct IndexedMarking {
    tlp_level: Option<TlpV2Level>,
    unrecognized_tlp: bool,
    statements: Vec<String>,
    marked_by: Vec<MarkingDefinitionId>,
}

/// Resolves effective TLP and statement markings from a bundle.
///
/// The nine predefined TLP 1.x and 2.0 marking-definition ids resolve to
/// their levels whether or not the bundle holds their definitions, and a
/// definition stored under one of those ids cannot change its level.
pub struct MarkingResolver<'b> {
    bundle: &'b Bundle,
    markings: HashMap<String, IndexedMarking>,
}

impl<'b> MarkingResolver<'b> {
    /// Build a resolver indexing all `marking-definition` objects in `bundle`.
    pub fn new(bundle: &'b Bundle) -> Self {
        let mut markings: HashMap<String, IndexedMarking> = predefined_tlp_levels()
            .map(|(id, level)| {
                let indexed = IndexedMarking {
                    tlp_level: Some(level),
                    ..IndexedMarking::default()
                };
                (id.to_owned(), indexed)
            })
            .collect();
        for object in bundle.objects() {
            if let StixObject::Meta(MetaObject::MarkingDefinition(marking)) = object {
                let indexed = markings.entry(marking.id.as_str().to_owned()).or_default();
                index_definition(indexed, marking);
            }
        }
        Self { bundle, markings }
    }

    /// Source bundle used to index marking definitions.
    pub fn bundle(&self) -> &'b Bundle {
        self.bundle
    }

    /// Effective marking for the whole object (object-level refs; most restrictive wins).
    pub fn effective_for_object(&self, obj: &StixObject) -> EffectiveMarking {
        let refs = object_marking_refs(obj);
        let mut effective = self.resolve_marking_refs(obj, &refs, &[]);
        effective.invalid_marking_refs = invalid_marking_entries(obj, false);
        effective
    }

    /// Effective marking for a specific property path or granular selector (e.g. `name`, `labels.[0]`).
    pub fn effective_for_property(&self, obj: &StixObject, property: &str) -> EffectiveMarking {
        self.effective_for_selector(obj, property)
    }

    /// Effective marking for a granular selector against `obj`.
    ///
    /// Object-level markings apply to every property, and granular markings
    /// whose selectors cover `selector` add to them; the most restrictive TLP
    /// level wins. Selectors resolve against the object together with the
    /// custom and extension properties the bundle captured for it, as at
    /// parse time. A granular marking that does not parse may cover any
    /// selector, so it is listed in
    /// [`invalid_marking_refs`](EffectiveMarking::invalid_marking_refs).
    pub fn effective_for_selector(&self, obj: &StixObject, selector: &str) -> EffectiveMarking {
        let mut refs = object_marking_refs(obj);
        let (granular_refs, language_tags) = match self.bundle.object_wire_value(obj) {
            Some(wire) => granular_contributions_for_selector(obj, selector, &wire),
            None => all_granular_contributions(obj),
        };
        refs.extend(granular_refs);
        let mut effective = self.resolve_marking_refs(obj, &refs, &language_tags);
        effective.invalid_marking_refs = invalid_marking_entries(obj, true);
        effective
    }

    /// True if disclosure of all of `obj` to `audience` is permitted under effective TLP rules.
    ///
    /// Counts the object-level markings and every granular marking, since
    /// disclosing the object discloses each marked property. False while any
    /// of those markings is unresolved, claims an unknown TLP level, or does
    /// not parse.
    pub fn permits_disclosure(&self, obj: &StixObject, audience: &IdentityId) -> bool {
        let mut refs = object_marking_refs(obj);
        refs.extend(all_granular_contributions(obj).0);
        let mut effective = self.resolve_marking_refs(obj, &refs, &[]);
        effective.invalid_marking_refs = invalid_marking_entries(obj, true);
        effective.permits_disclosure(disclosure_context_for_audience(obj, audience))
    }

    /// True if disclosure of the content `selector` picks out of `obj` to
    /// `audience` is permitted, under [`effective_for_selector`](Self::effective_for_selector).
    pub fn permits_property_disclosure(
        &self,
        obj: &StixObject,
        selector: &str,
        audience: &IdentityId,
    ) -> bool {
        self.effective_for_selector(obj, selector)
            .permits_disclosure(disclosure_context_for_audience(obj, audience))
    }

    fn resolve_marking_refs(
        &self,
        obj: &StixObject,
        refs: &[MarkingDefinitionId],
        language_tags: &[String],
    ) -> EffectiveMarking {
        let mut built = Resolution::default();
        built.effective.language_tags = language_tags.to_vec();
        let self_id = obj.id().as_str();
        for marking_id in refs {
            let key = marking_id.as_stix_id().as_str();
            if key == self_id || !built.listed.insert(key) {
                continue;
            }
            built.effective.all_marking_ids.push(marking_id.clone());
            let Some(marking) = self.markings.get(key) else {
                built.unresolved(marking_id);
                continue;
            };
            built.apply_tlp(marking_id, marking);
            for statement in &marking.statements {
                if built.statements.insert(statement) {
                    built.effective.statement_markings.push(statement.clone());
                }
            }
            self.apply_inherited(&mut built, marking, self_id);
        }
        built.effective
    }

    /// Apply the TLP markings on `marking`, and on the definitions those
    /// markings name, to `built`.
    fn apply_inherited<'a>(
        &'a self,
        built: &mut Resolution<'a>,
        marking: &'a IndexedMarking,
        self_id: &str,
    ) {
        let mut pending: Vec<&MarkingDefinitionId> = marking.marked_by.iter().collect();
        while let Some(id) = pending.pop() {
            let key = id.as_stix_id().as_str();
            if key == self_id || !built.inherited.insert(key) {
                continue;
            }
            match self.markings.get(key) {
                Some(inherited) => {
                    built.apply_tlp(id, inherited);
                    pending.extend(&inherited.marked_by);
                }
                None => built.unresolved(id),
            }
        }
    }
}

/// An [`EffectiveMarking`] being built, with the sets that keep each of its
/// lists free of repeats in time linear in the markings read.
#[derive(Default)]
struct Resolution<'a> {
    effective: EffectiveMarking,
    listed: HashSet<&'a str>,
    inherited: HashSet<&'a str>,
    unresolved: HashSet<&'a str>,
    unrecognized: HashSet<&'a str>,
    statements: HashSet<&'a str>,
}

impl<'a> Resolution<'a> {
    fn unresolved(&mut self, id: &'a MarkingDefinitionId) {
        if self.unresolved.insert(id.as_stix_id().as_str()) {
            self.effective.unresolved_marking_refs.push(id.clone());
        }
    }

    fn apply_tlp(&mut self, id: &'a MarkingDefinitionId, marking: &IndexedMarking) {
        if let Some(level) = marking.tlp_level {
            self.effective.tlp_level = Some(most_restrictive(self.effective.tlp_level, level));
        }
        if marking.unrecognized_tlp && self.unrecognized.insert(id.as_stix_id().as_str()) {
            self.effective.unrecognized_tlp_refs.push(id.clone());
        }
    }
}

/// Merge what `marking` says into the entry for its id.
///
/// A predefined TLP id keeps the level from the predefined table.
fn index_definition(indexed: &mut IndexedMarking, marking: &MarkingDefinition) {
    if predefined_tlp_level(marking.id.as_str()).is_none() {
        let mut claim = TlpClaim::default();
        read_tlp_claims(marking, &mut claim);
        if let Some(level) = claim.level {
            indexed.tlp_level = Some(most_restrictive(indexed.tlp_level, level));
        }
        indexed.unrecognized_tlp |= claim.unrecognized;
    }
    if let Some(statement) = StatementMarking::from_marking_definition(marking) {
        indexed.statements.push(statement.statement);
    }
    indexed
        .marked_by
        .extend(marking.object_marking_refs.iter().cloned());
}

#[derive(Default)]
struct TlpClaim {
    level: Option<TlpV2Level>,
    unrecognized: bool,
}

impl TlpClaim {
    fn add(&mut self, level: Option<TlpV2Level>) {
        match level {
            Some(level) => self.level = Some(most_restrictive(self.level, level)),
            None => self.unrecognized = true,
        }
    }
}

/// Every TLP level a custom marking definition claims, by the TLP 2.0
/// extension, a legacy `tlp` definition, or a `TLP:` name.
fn read_tlp_claims(marking: &MarkingDefinition, claim: &mut TlpClaim) {
    if let Some(entry) = marking.extensions.get(TLP2_EXTENSION_ID) {
        claim.add(
            entry
                .properties
                .get("tlp_2_0")
                .and_then(serde_json::Value::as_str)
                .and_then(TlpV2Level::from_extension_value),
        );
    }
    let legacy = marking
        .definition
        .as_ref()
        .and_then(|value| value.get("tlp"));
    let legacy_type = marking
        .definition_type
        .as_deref()
        .is_some_and(|kind| kind.eq_ignore_ascii_case("tlp"));
    if legacy.is_some() || legacy_type {
        claim.add(
            legacy
                .and_then(serde_json::Value::as_str)
                .and_then(TlpV2Level::from_extension_value),
        );
    }
    if let Some(name) = marking.name.as_deref().map(str::trim)
        && let Some(prefix) = name.get(..4)
        && prefix.eq_ignore_ascii_case("tlp:")
    {
        // The level is the word after `TLP:`; text after it, as in
        // `TLP:AMBER (partners only)`, does not change it.
        let rest = name[4..].trim_start();
        let word = rest
            .split(|ch: char| !(ch.is_ascii_alphabetic() || ch == '+'))
            .next()
            .unwrap_or_default();
        claim.add(TlpV2Level::from_extension_value(word));
    }
}

/// The nine predefined TLP marking-definition ids and their TLP 2.0 levels.
#[allow(deprecated)]
fn predefined_tlp_levels() -> impl Iterator<Item = (&'static str, TlpV2Level)> {
    use crate::model::meta::{
        TLP1_AMBER_ID, TLP1_GREEN_ID, TLP1_RED_ID, TLP1_WHITE_ID, TLP2_AMBER_ID,
        TLP2_AMBER_STRICT_ID, TLP2_CLEAR_ID, TLP2_GREEN_ID, TLP2_RED_ID,
    };
    [
        TLP1_WHITE_ID,
        TLP1_GREEN_ID,
        TLP1_AMBER_ID,
        TLP1_RED_ID,
        TLP2_CLEAR_ID,
        TLP2_GREEN_ID,
        TLP2_AMBER_ID,
        TLP2_AMBER_STRICT_ID,
        TLP2_RED_ID,
    ]
    .into_iter()
    .filter_map(|id| predefined_tlp_level(id).map(|level| (id, level)))
}

#[allow(deprecated)]
fn predefined_tlp_level(id: &str) -> Option<TlpV2Level> {
    TlpV2Level::from_marking_id_str(id)
        .or_else(|| TlpV1Level::from_marking_id(id).map(TlpV1Level::to_v2))
}

fn disclosure_context_for_audience(obj: &StixObject, audience: &IdentityId) -> DisclosureContext {
    if object_created_by_ref(obj)
        .is_some_and(|creator| creator.as_stix_id() == audience.as_stix_id())
    {
        DisclosureContext::SameOrganization
    } else {
        DisclosureContext::ThirdParty
    }
}

fn object_created_by_ref(obj: &StixObject) -> Option<IdentityId> {
    match obj {
        StixObject::Sdo(sdo) => sdo.common_props().created_by_ref.clone(),
        StixObject::Sro(sro) => sro.common_props().created_by_ref.clone(),
        StixObject::Sco(_) => None,
        StixObject::Meta(MetaObject::MarkingDefinition(marking)) => marking.created_by_ref.clone(),
        StixObject::Meta(MetaObject::LanguageContent(content)) => {
            content.common.created_by_ref.clone()
        }
        StixObject::Meta(MetaObject::ExtensionDefinition(ext)) => ext.common.created_by_ref.clone(),
        StixObject::Custom(custom) => custom_created_by_ref(custom),
    }
}

fn most_restrictive(current: Option<TlpV2Level>, next: TlpV2Level) -> TlpV2Level {
    match current {
        Some(existing) if existing >= next => existing,
        _ => next,
    }
}

fn object_marking_refs(object: &StixObject) -> Vec<MarkingDefinitionId> {
    match object {
        StixObject::Sdo(sdo) => sdo_sro_marking_refs(sdo.common_props()),
        StixObject::Sro(sro) => sdo_sro_marking_refs(sro.common_props()),
        StixObject::Sco(sco) => sco_marking_refs(sco.common_props()),
        StixObject::Meta(MetaObject::MarkingDefinition(marking)) => {
            marking.object_marking_refs.clone()
        }
        StixObject::Meta(MetaObject::LanguageContent(content)) => {
            sdo_sro_marking_refs(&content.common)
        }
        StixObject::Meta(MetaObject::ExtensionDefinition(ext)) => sdo_sro_marking_refs(&ext.common),
        StixObject::Custom(custom) => custom_object_marking_refs(custom).valid,
    }
}

fn granular_contributions_for_selector(
    object: &StixObject,
    selector: &str,
    wire: &serde_json::Value,
) -> (Vec<MarkingDefinitionId>, Vec<String>) {
    let granular = granular_markings(object);
    let mut marking_refs = Vec::new();
    let mut language_tags = Vec::new();
    for entry in granular {
        let applies = entry
            .selectors
            .iter()
            .any(|granular_selector| selector_matches_target(wire, granular_selector, selector));
        if !applies {
            continue;
        }
        if let Some(marking_ref) = &entry.marking_ref {
            marking_refs.push(marking_ref.clone());
        }
        if let Some(lang) = &entry.lang {
            language_tags.push(lang.as_str().to_owned());
        }
    }
    (marking_refs, language_tags)
}

/// Every granular marking ref and language tag on `object`, whatever its selectors.
fn all_granular_contributions(object: &StixObject) -> (Vec<MarkingDefinitionId>, Vec<String>) {
    let mut marking_refs = Vec::new();
    let mut language_tags = Vec::new();
    for entry in granular_markings(object) {
        marking_refs.extend(entry.marking_ref);
        language_tags.extend(entry.lang.map(|lang| lang.as_str().to_owned()));
    }
    (marking_refs, language_tags)
}

/// Marking entries on a custom object that do not parse, as written: refs
/// that are not marking-definition ids, and, with `granular`, granular
/// markings. Parsing rejects both on typed objects.
fn invalid_marking_entries(object: &StixObject, granular: bool) -> Vec<String> {
    let StixObject::Custom(custom) = object else {
        return Vec::new();
    };
    let mut invalid = custom_object_marking_refs(custom).invalid;
    if granular {
        invalid.extend(custom_granular_markings(custom).invalid);
    }
    invalid
}

fn granular_markings(object: &StixObject) -> Vec<GranularMarking> {
    match object {
        StixObject::Sdo(sdo) => sdo.common_props().granular_markings.clone(),
        StixObject::Sro(sro) => sro.common_props().granular_markings.clone(),
        StixObject::Sco(sco) => sco.common_props().granular_markings.clone(),
        StixObject::Meta(MetaObject::MarkingDefinition(marking)) => {
            marking.granular_markings.clone()
        }
        StixObject::Meta(MetaObject::LanguageContent(content)) => {
            content.common.granular_markings.clone()
        }
        StixObject::Meta(MetaObject::ExtensionDefinition(ext)) => {
            ext.common.granular_markings.clone()
        }
        StixObject::Custom(custom) => custom_granular_markings(custom).valid,
    }
}

fn sdo_sro_marking_refs(common: &SdoSroCommonProps) -> Vec<MarkingDefinitionId> {
    common.object_marking_refs.clone()
}

fn sco_marking_refs(common: &ScoCommonProps) -> Vec<MarkingDefinitionId> {
    common.object_marking_refs.clone()
}

#[cfg(test)]
mod object {
    use super::*;
    use crate::model::{SdoObject, StixObject};
    use crate::parse_bundle;

    #[test]
    fn most_restrictive_wins() {
        let bundle = parse_bundle(include_str!(
            "../../tests/fixtures/marking/object-red-green.json"
        ))
        .expect("parse");
        let resolver = MarkingResolver::new(&bundle);
        let indicator = bundle
            .objects()
            .iter()
            .find_map(|object| match object {
                StixObject::Sdo(SdoObject::Indicator(ind)) => Some(ind),
                _ => None,
            })
            .expect("indicator");
        let effective = resolver
            .effective_for_object(&StixObject::Sdo(SdoObject::Indicator(indicator.clone())));
        assert_eq!(effective.tlp_level, Some(TlpV2Level::Red));
    }
}

#[cfg(test)]
mod property {
    use super::*;
    use crate::model::{SdoObject, StixObject};
    use crate::parse_bundle;

    #[test]
    fn granular_selector_applied() {
        let bundle = parse_bundle(include_str!(
            "../../tests/fixtures/marking/object-red-green.json"
        ))
        .expect("parse");
        let resolver = MarkingResolver::new(&bundle);
        let indicator = bundle
            .objects()
            .iter()
            .find_map(|object| match object {
                StixObject::Sdo(SdoObject::Indicator(ind)) => Some(ind),
                _ => None,
            })
            .expect("indicator");
        let object = StixObject::Sdo(SdoObject::Indicator(indicator.clone()));
        let name = resolver.effective_for_property(&object, "name");
        assert_eq!(name.tlp_level, Some(TlpV2Level::Red));
        assert_eq!(
            name.all_marking_ids
                .iter()
                .map(|id| id.as_stix_id().as_str())
                .collect::<Vec<_>>(),
            vec![
                crate::model::meta::TLP2_RED_ID,
                crate::model::meta::TLP2_GREEN_ID
            ]
        );
        assert_eq!(
            resolver.effective_for_property(&object, "pattern"),
            resolver.effective_for_object(&object)
        );
        assert_eq!(
            resolver.effective_for_object(&object).tlp_level,
            Some(TlpV2Level::Red)
        );
    }
}

#[cfg(test)]
mod disclosure {
    use super::*;
    use crate::model::meta::{TLP2_AMBER_STRICT_ID, TLP2_CLEAR_ID};
    use crate::model::{SdoObject, StixObject};
    use crate::parse_bundle;

    #[test]
    fn audience_drives_disclosure_context() {
        let bundle = parse_bundle(include_str!(
            "../../tests/fixtures/marking/object-red-green.json"
        ))
        .expect("parse");
        let resolver = MarkingResolver::new(&bundle);
        let indicator = bundle
            .objects()
            .iter()
            .find_map(|object| match object {
                StixObject::Sdo(SdoObject::Indicator(ind)) => Some(ind),
                _ => None,
            })
            .expect("indicator");
        let object = StixObject::Sdo(SdoObject::Indicator(indicator.clone()));
        let outsider = IdentityId::from_stix_id(
            "identity--00000000-0000-0000-0000-000000009999"
                .parse()
                .expect("id"),
        )
        .expect("identity");
        assert!(!resolver.permits_disclosure(&object, &outsider));
    }

    #[test]
    fn amber_strict_blocks_outside_creator() {
        let json = r#"{
          "type": "bundle",
          "id": "bundle--00000000-0000-0000-0000-000000000020",
          "objects": [
            {
              "type": "marking-definition",
              "spec_version": "2.1",
              "id": "marking-definition--939a9414-1955-4a77-93a3-5a4ec65c9b6e",
              "created": "2022-03-11T19:45:00.000Z",
              "name": "TLP:AMBER+STRICT",
              "extensions": {
                "extension-definition--60477d8d-78ac-1058-8160-d776f9386f83": {
                  "extension_type": "property-extension",
                  "tlp_2_0": "amber+strict"
                }
              }
            },
            {
              "type": "identity",
              "spec_version": "2.1",
              "id": "identity--11111111-1111-1111-1111-111111111111",
              "created": "2016-05-12T08:17:27.000Z",
              "modified": "2016-05-12T08:17:27.000Z",
              "name": "Creator Org"
            },
            {
              "type": "identity",
              "spec_version": "2.1",
              "id": "identity--22222222-2222-2222-2222-222222222222",
              "created": "2016-05-12T08:17:27.000Z",
              "modified": "2016-05-12T08:17:27.000Z",
              "name": "Other Org"
            },
            {
              "type": "indicator",
              "spec_version": "2.1",
              "id": "indicator--33333333-3333-3333-3333-333333333333",
              "created": "2016-05-12T08:17:27.000Z",
              "modified": "2016-05-12T08:17:27.000Z",
              "created_by_ref": "identity--11111111-1111-1111-1111-111111111111",
              "pattern": "[file:hashes.MD5 = '644bf17e482f443f763b0b7355b14372']",
              "pattern_type": "stix",
              "valid_from": "2016-05-12T08:17:27.000Z",
              "object_marking_refs": [
                "marking-definition--939a9414-1955-4a77-93a3-5a4ec65c9b6e"
              ]
            }
          ]
        }"#;
        let bundle = parse_bundle(json).expect("parse");
        let resolver = MarkingResolver::new(&bundle);
        let indicator = bundle
            .objects()
            .iter()
            .find_map(|object| match object {
                StixObject::Sdo(SdoObject::Indicator(ind)) => Some(ind),
                _ => None,
            })
            .expect("indicator");
        let object = StixObject::Sdo(SdoObject::Indicator(indicator.clone()));
        let creator = IdentityId::from_stix_id(
            "identity--11111111-1111-1111-1111-111111111111"
                .parse()
                .expect("creator"),
        )
        .expect("identity");
        let other = IdentityId::from_stix_id(
            "identity--22222222-2222-2222-2222-222222222222"
                .parse()
                .expect("other"),
        )
        .expect("identity");
        assert!(resolver.permits_disclosure(&object, &creator));
        assert!(!resolver.permits_disclosure(&object, &other));
        let _ = (TLP2_AMBER_STRICT_ID, TLP2_CLEAR_ID);
    }

    #[test]
    fn granular_amber_strict_reaches_only_the_creator() {
        let creator = "identity--00000000-0000-4000-8000-0000000f0f0f";
        let json = format!(
            r#"{{"type":"bundle","id":"bundle--44444444-4444-4444-8444-444444444444","objects":[{{"type":"identity","spec_version":"2.1","id":"{creator}","created":"2016-05-12T08:17:27.000Z","modified":"2016-05-12T08:17:27.000Z","name":"Creator Org"}},{{"type":"indicator","spec_version":"2.1","id":"indicator--33333333-3333-4333-8333-333333333333","created":"2016-05-12T08:17:27.000Z","modified":"2016-05-12T08:17:27.000Z","created_by_ref":"{creator}","description":"Strict context","pattern":"[file:hashes.MD5 = '644bf17e482f443f763b0b7355b14372']","pattern_type":"stix","valid_from":"2016-05-12T08:17:27.000Z","granular_markings":[{{"selectors":["description"],"marking_ref":"{TLP2_AMBER_STRICT_ID}"}}]}}]}}"#
        );
        let bundle = crate::model::Bundle::parse_with_options(
            &json,
            &crate::model::ParseOptions::default().interop_bundle(),
        )
        .expect("parse");
        let resolver = MarkingResolver::new(&bundle);
        let object = bundle
            .objects()
            .iter()
            .find(|object| object.id().as_str().starts_with("indicator--"))
            .expect("indicator");
        let identity =
            |id: &str| IdentityId::from_stix_id(id.parse().expect("id")).expect("identity");
        let creator = identity(creator);
        let other = identity("identity--22222222-2222-4222-8222-222222222222");
        assert!(resolver.permits_disclosure(object, &creator));
        assert!(resolver.permits_property_disclosure(object, "description", &creator));
        assert!(!resolver.permits_disclosure(object, &other));
        assert!(!resolver.permits_property_disclosure(object, "description", &other));
    }
}
