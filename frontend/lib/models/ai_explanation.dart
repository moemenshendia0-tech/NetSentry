class UnverifiedClaim {
  const UnverifiedClaim({required this.claim, required this.indicators});

  final String claim;
  final List<String> indicators;

  factory UnverifiedClaim.fromJson(Map<String, dynamic> json) =>
      UnverifiedClaim(
        claim: json['claim']?.toString() ?? '',
        indicators: json['unverified_indicators'] is List
            ? (json['unverified_indicators'] as List)
                  .map((item) => item.toString())
                  .where((item) => item.isNotEmpty)
                  .toList()
            : const [],
      );
}

class MitreMapping {
  const MitreMapping({
    required this.mapping,
    required this.supported,
    required this.reason,
  });

  final String mapping;
  final bool supported;
  final String reason;

  factory MitreMapping.fromJson(Map<String, dynamic> json) => MitreMapping(
    mapping: json['mapping']?.toString() ?? '',
    supported: json['supported'] == true,
    reason: json['reason']?.toString() ?? '',
  );
}

/// AI-generated analysis returned by
/// `POST /api/alerts/{alert_id}/explain` under the `explanation` key.
class AIExplanation {
  const AIExplanation({
    required this.aiGenerated,
    required this.alertId,
    required this.summary,
    required this.verifiedFacts,
    required this.unverifiedClaims,
    required this.interpretation,
    required this.recommendedSteps,
    required this.mitreAttack,
    required this.mitreAttackSupported,
    required this.confidence,
    required this.limitations,
    this.provider,
    this.model,
  });

  final bool aiGenerated;
  final String alertId;
  final String summary;
  final List<String> verifiedFacts;
  final List<UnverifiedClaim> unverifiedClaims;
  final String interpretation;
  final List<String> recommendedSteps;
  final List<MitreMapping> mitreAttack;
  final bool mitreAttackSupported;
  final String confidence;
  final List<String> limitations;
  final String? provider;
  final String? model;

  static List<String> _strings(Object? value) => value is List
      ? value
            .map((item) => item.toString())
            .where((item) => item.isNotEmpty)
            .toList()
      : const [];

  factory AIExplanation.fromJson(Map<String, dynamic> json) => AIExplanation(
    aiGenerated: json['ai_generated'] == true,
    alertId: json['alert_id']?.toString() ?? '',
    summary: json['summary']?.toString() ?? '',
    verifiedFacts: _strings(json['observed_facts_verified']),
    unverifiedClaims: json['observed_facts_unverified'] is List
        ? (json['observed_facts_unverified'] as List)
              .whereType<Map<String, dynamic>>()
              .map(UnverifiedClaim.fromJson)
              .toList()
        : const [],
    interpretation: json['possible_interpretation']?.toString() ?? '',
    recommendedSteps: _strings(json['recommended_investigation_steps']),
    mitreAttack: json['mitre_attack'] is List
        ? (json['mitre_attack'] as List)
              .whereType<Map<String, dynamic>>()
              .map(MitreMapping.fromJson)
              .toList()
        : const [],
    mitreAttackSupported: json['mitre_attack_supported'] == true,
    confidence: json['confidence']?.toString() ?? 'unknown',
    limitations: _strings(json['limitations']),
    provider: json['provider']?.toString(),
    model: json['model']?.toString(),
  );
}
