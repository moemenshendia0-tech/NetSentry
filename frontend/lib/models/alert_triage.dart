class TriageFact {
  const TriageFact({
    required this.field,
    required this.label,
    required this.value,
  });

  final String field;
  final String label;
  final String value;

  factory TriageFact.fromJson(Map<String, dynamic> json) => TriageFact(
    field: json['field']?.toString() ?? '',
    label: json['label']?.toString() ?? json['field']?.toString() ?? '',
    value: json['value']?.toString() ?? '',
  );
}

/// Read-only evidence-backed triage returned by
/// `GET /api/alerts/{alert_id}/triage`.
class AlertTriage {
  const AlertTriage({
    required this.alertId,
    required this.riskPriority,
    required this.priorityGuidance,
    required this.assessment,
    required this.observedFacts,
    required this.missingContext,
    required this.recommendedSteps,
    required this.limitations,
  });

  final String alertId;
  final String riskPriority;
  final String priorityGuidance;
  final String assessment;
  final List<TriageFact> observedFacts;
  final List<String> missingContext;
  final List<String> recommendedSteps;
  final List<String> limitations;

  static List<String> _strings(Object? value) => value is List
      ? value
            .map((item) => item.toString())
            .where((item) => item.isNotEmpty)
            .toList()
      : const [];

  factory AlertTriage.fromJson(Map<String, dynamic> json) => AlertTriage(
    alertId: json['alert_id']?.toString() ?? '',
    riskPriority: json['risk_priority']?.toString() ?? 'unknown',
    priorityGuidance: json['priority_guidance']?.toString() ?? '',
    assessment: json['assessment']?.toString() ?? '',
    observedFacts: json['observed_facts'] is List
        ? (json['observed_facts'] as List)
              .whereType<Map<String, dynamic>>()
              .map(TriageFact.fromJson)
              .toList()
        : const [],
    missingContext: _strings(json['missing_context']),
    recommendedSteps: _strings(json['recommended_steps']),
    limitations: _strings(json['limitations']),
  );
}
