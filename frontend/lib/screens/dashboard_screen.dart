import 'dart:convert';
import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../models/alert.dart';
import '../models/alert_triage.dart';
import '../models/ai_explanation.dart';
import '../models/alerts_page.dart';
import '../models/capture.dart';
import '../models/dashboard_stats.dart';
import '../models/health_status.dart';
import '../models/network_analysis.dart';
import 'malware_intelligence_screen.dart';
import '../services/alerts_csv.dart';
import '../services/csv_download.dart';
import '../services/api_client.dart';
import '../theme/soc_theme.dart';
import '../widgets/soc_navigation.dart';

enum _AlertSort { newest, severity }

class DashboardScreen extends StatefulWidget {
  const DashboardScreen({super.key, required this.apiClient, this.onCsvExport});
  final ApiClient apiClient;
  final ValueChanged<String>? onCsvExport;

  @override
  State<DashboardScreen> createState() => _DashboardScreenState();
}

class _DashboardScreenState extends State<DashboardScreen> {
  final _scaffoldKey = GlobalKey<ScaffoldState>();
  final _dashboardTopKey = GlobalKey();
  final _alertsPanelKey = GlobalKey();
  final _networkPanelKey = GlobalKey();
  final _dashboardScroll = ScrollController();
  static const _pageSize = 20;
  static const _fetchPageSize = 500;
  final _search = TextEditingController();
  DashboardStats? _stats;
  HealthStatus? _health;
  CaptureInventory? _captureInventory;
  String? _selectedCaptureId;
  List<Alert> _allAlerts = const [];
  List<Alert> _matchingAlerts = const [];
  List<Alert> _visibleAlerts = const [];
  NetworkAnalysis? _networkAnalysis;
  String? _networkError;
  Alert? _selectedAlert;
  String? _severity;
  String? _source;
  String? _ruleId;
  String? _ipFilterColumn;
  String? _ipFilterValue;
  String? _error;
  bool _loading = true;
  bool _backendUnavailable = false;
  int _page = 1;
  _AlertSort _sort = _AlertSort.newest;
  String _activeNavigation = 'dashboard';

  int get _totalAlerts => _stats?.totalAlerts ?? 0;
  bool get _hasFilters =>
      _search.text.trim().isNotEmpty ||
      _severity != null ||
      _source != null ||
      _ruleId != null ||
      _ipFilterValue != null;
  Pagination get _pageInfo => Pagination(
    page: _page,
    pageSize: _pageSize,
    total: _matchingAlerts.length,
    totalPages: (_matchingAlerts.length + _pageSize - 1) ~/ _pageSize,
  );

  @override
  void initState() {
    super.initState();
    _loadDashboard();
  }

  @override
  void dispose() {
    _search.dispose();
    _dashboardScroll.dispose();
    super.dispose();
  }

  Future<void> _loadDashboard() async {
    setState(() {
      _loading = true;
      _error = null;
      _backendUnavailable = false;
    });
    try {
      final health = await widget.apiClient.getHealth();
      if (!mounted) return;
      _health = health;
      if (!health.isAvailable) {
        setState(() {
          _loading = false;
          _backendUnavailable = true;
          _error =
              'The API is running, but the unified alerts file is unavailable.';
        });
        return;
      }

      CaptureInventory? inventory;
      try {
        inventory = await widget.apiClient.getCaptureInventory();
      } on ApiException {
        inventory = null;
      } catch (_) {
        inventory = null;
      }
      if (!mounted) return;
      final selected =
          (inventory?.hasMultipleCaptures ?? false) &&
              inventory!.captures.any((item) => item.id == _selectedCaptureId)
          ? _selectedCaptureId
          : null;

      final result = await Future.wait<Object>([
        widget.apiClient.getStats(captureId: selected),
        _loadAllAlerts(captureId: selected),
      ]);
      NetworkAnalysis? network;
      String? networkError;
      try {
        network = await widget.apiClient.getNetworkAnalysis(
          captureId: selected,
        );
      } on ApiException catch (error) {
        networkError = error.message;
      } catch (error) {
        networkError = 'Network analysis is unavailable: $error';
      }
      if (!mounted) return;
      setState(() {
        _captureInventory = inventory;
        _selectedCaptureId = selected;
        _stats = result[0] as DashboardStats;
        _allAlerts = result[1] as List<Alert>;
        _networkAnalysis = network;
        _networkError = networkError;
        _page = 1;
        _applyAlertView();
        _loading = false;
      });
    } on ApiException catch (error) {
      if (!mounted) return;
      setState(() {
        _error = error.message;
        _backendUnavailable = error.statusCode == null;
        _loading = false;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _error = 'Unable to load dashboard: $error';
        _loading = false;
      });
    }
  }

  Future<List<Alert>> _loadAllAlerts({String? captureId}) async {
    final first = await widget.apiClient.getAlerts(
      page: 1,
      pageSize: _fetchPageSize,
      captureId: captureId,
    );
    final alerts = [...first.alerts];
    for (var page = 2; page <= first.pagination.totalPages; page++) {
      final next = await widget.apiClient.getAlerts(
        page: page,
        pageSize: _fetchPageSize,
        captureId: captureId,
      );
      alerts.addAll(next.alerts);
    }
    return alerts;
  }

  void _selectCapture(String? captureId) {
    if (captureId == _selectedCaptureId) return;
    setState(() {
      _selectedCaptureId = captureId;
      _search.clear();
      _severity = null;
      _source = null;
      _ruleId = null;
      _ipFilterColumn = null;
      _ipFilterValue = null;
      _selectedAlert = null;
      _networkAnalysis = null;
      _networkError = null;
      _page = 1;
    });
    _loadDashboard();
  }

  void _applyAlertView() {
    final query = _search.text.trim().toLowerCase();
    final results = _allAlerts.where((alert) {
      final bySeverity =
          _severity == null || alert.severity.toLowerCase() == _severity;
      final bySource =
          _source == null ||
          alert.sourceTool.toLowerCase() == _source!.toLowerCase();
      final byRule = _ruleId == null || alert.ruleId == _ruleId;
      final byIp =
          _ipFilterValue == null ||
          (_ipFilterColumn == 'src_ip'
              ? alert.srcIp.trim() == _ipFilterValue
              : alert.dstIp.trim() == _ipFilterValue);
      return bySeverity &&
          bySource &&
          byRule &&
          byIp &&
          alert.matchesSearch(query);
    }).toList();
    results.sort(
      _sort == _AlertSort.severity ? _compareSeverity : _compareNewest,
    );
    _matchingAlerts = List.unmodifiable(results);
    if (_selectedAlert != null &&
        !_matchingAlerts.any(
          (alert) => alert.alertId == _selectedAlert!.alertId,
        )) {
      _selectedAlert = _matchingAlerts.isEmpty ? null : _matchingAlerts.first;
    } else if (_selectedAlert == null && _matchingAlerts.isNotEmpty) {
      _selectedAlert = _matchingAlerts.first;
    }
    final pageCount = (_matchingAlerts.length + _pageSize - 1) ~/ _pageSize;
    _page = _page.clamp(1, math.max(pageCount, 1));
    _updateVisiblePage();
  }

  int _compareNewest(Alert a, Alert b) {
    final left = a.parsedTimestamp, right = b.parsedTimestamp;
    if (left == null && right != null) return 1;
    if (left != null && right == null) return -1;
    if (left != null && right != null) {
      final byTime = right.compareTo(left);
      if (byTime != 0) return byTime;
    }
    return a.alertId.compareTo(b.alertId);
  }

  int _compareSeverity(Alert a, Alert b) {
    final bySeverity = _severityRank(a.severity)
        .compareTo(_severityRank(b.severity));
    return bySeverity != 0 ? bySeverity : _compareNewest(a, b);
  }

  int _severityRank(String severity) => switch (severity.toLowerCase()) {
    'critical' => 0,
    'high' => 1,
    'medium' => 2,
    'low' => 3,
    'informational' || 'info' => 4,
    _ => 5,
  };

  void _updateVisiblePage() {
    final start = (_page - 1) * _pageSize;
    _visibleAlerts = _matchingAlerts
        .skip(start)
        .take(_pageSize)
        .toList(growable: false);
  }

  void _onSearchChanged(String _) {
    setState(() {
      _page = 1;
      _applyAlertView();
    });
  }

  void _clearSearch() {
    _search.clear();
    _onSearchChanged('');
  }

  void _setFilters({String? severity, String? source, String? ruleId}) {
    setState(() {
      _severity = severity == null || severity.isEmpty ? null : severity;
      _source = source == null || source.isEmpty ? null : source;
      _ruleId = ruleId == null || ruleId.isEmpty ? null : ruleId;
      _page = 1;
      _applyAlertView();
    });
  }

  void _clearFilters() {
    _search.clear();
    setState(() {
      _severity = null;
      _source = null;
      _ruleId = null;
      _ipFilterColumn = null;
      _ipFilterValue = null;
      _page = 1;
      _applyAlertView();
    });
  }

  void _setSort(_AlertSort sort) {
    setState(() {
      _sort = sort;
      _applyAlertView();
    });
  }

  void _goToPage(int page) {
    if (page < 1 || page > _pageInfo.totalPages) return;
    setState(() {
      _page = page;
      _updateVisiblePage();
    });
  }

  void _showDetails(Alert alert) {
    showDialog<void>(
      context: context,
      builder: (_) => AlertDetailsDialog(
        alert: alert,
        loadDetails: () => widget.apiClient.getAlert(
          alert.alertId,
          captureId: _selectedCaptureId,
        ),
        loadTriage: () => widget.apiClient.getAlertTriage(
          alert.alertId,
          captureId: _selectedCaptureId,
        ),
        loadExplanation: () => widget.apiClient.explainAlert(
          alert.alertId,
          captureId: _selectedCaptureId,
        ),
      ),
    );
  }

  void _selectAlert(Alert alert) {
    setState(() => _selectedAlert = alert);
  }

  void _exportCsv() {
    if (_matchingAlerts.isEmpty) return;
    final csv = buildAlertsCsv(_matchingAlerts);
    final callback = widget.onCsvExport;
    if (callback != null) {
      callback(csv);
      return;
    }
    downloadCsv('soc-alerts-filtered.csv', csv);
  }

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, constraints) {
      final desktop = constraints.maxWidth >= 1180;
      return Scaffold(
        key: _scaffoldKey,
        backgroundColor: SocColors.background,
        drawer: desktop
            ? null
            : Drawer(
                width: math.min(320, constraints.maxWidth * .86),
                backgroundColor: SocColors.secondary,
                child: SocNavigation(
                  compact: true,
                  selected: _activeNavigation,
                  onDashboard: () => Navigator.of(context).pop(),
                  onAlerts: () => _scrollToAlerts(closeDrawer: true),
                  onNetworkAnalysis: () =>
                      _scrollToNetworkAnalysis(closeDrawer: true),
                  onThreatIntelligence: () =>
                      _openMalwareIntelligence(closeDrawer: true),
                ),
              ),
        body: SocPageBackground(
          child: SafeArea(
            child: desktop
                ? Row(
                    children: [
                      SocNavigation(
                        selected: _activeNavigation,
                        onDashboard: _scrollToDashboardTop,
                        onAlerts: _scrollToAlerts,
                        onNetworkAnalysis: _scrollToNetworkAnalysis,
                        onThreatIntelligence: _openMalwareIntelligence,
                      ),
                      Expanded(
                        child: SelectionArea(
                          child: _dashboardContent(
                            constraints.maxWidth - 88,
                            desktop: true,
                          ),
                        ),
                      ),
                    ],
                  )
                : SelectionArea(
                    child: _dashboardContent(
                      constraints.maxWidth,
                      desktop: false,
                    ),
                  ),
          ),
        ),
      );
    },
  );

  Widget _dashboardContent(double width, {required bool desktop}) =>
      LayoutBuilder(
        builder: (context, constraints) {
          final wide = constraints.maxWidth >= 760;
          final padding = desktop
              ? 30.0
              : wide
              ? 24.0
              : 16.0;
          return Align(
            alignment: Alignment.topCenter,
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 1480),
              child: CustomScrollView(
                controller: _dashboardScroll,
                slivers: [
                  SliverPadding(
                    padding: EdgeInsets.fromLTRB(padding, 24, padding, 32),
                    sliver: SliverToBoxAdapter(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          KeyedSubtree(
                            key: _dashboardTopKey,
                            child: _header(wide, desktop: desktop),
                          ),
                          const SizedBox(height: 18),
                          const SizedBox(height: 18),
                          if (_loading && _stats == null)
                            const _Loading()
                          else if (_backendUnavailable && _stats == null)
                            _StatusPanel(
                              icon: Icons.cloud_off_outlined,
                              title: 'Backend unavailable',
                              message: _error ?? 'The API cannot be reached.',
                              action: 'Retry connection',
                              onRetry: _loadDashboard,
                            )
                          else if (_error != null && _stats == null)
                            _StatusPanel(
                              icon: Icons.error_outline,
                              title: 'Unable to load dashboard',
                              message: _error!,
                              action: 'Try again',
                              onRetry: _loadDashboard,
                            )
                          else if (_stats != null) ...[
                            _captureStrip(),
                            if (_captureInventory?.hasMultipleCaptures ?? false)
                              const SizedBox(height: 14),
                            const _SectionHeading(
                              title: 'Operational overview',
                              subtitle: 'Imported detections and source distribution for this analysis run.',
                            ),
                            _pipelineStrip(),
                            const SizedBox(height: 16),
                            _summary(width),
                            const SizedBox(height: 18),
                            _workbench(wide),
                            const SizedBox(height: 20),
                            _distributions(wide),
                            const SizedBox(height: 20),
                            _activityAndProjectFindings(wide),
                            const SizedBox(height: 20),
                            _networkAnalysisPanel(wide),
                            const SizedBox(height: 20),
                            _intelligencePanel(),
                            const SizedBox(height: 20),
                            _recentDetections(),
                          ],
                        ],
                      ),
                    ),
                  ),
                ],
              ),
            ),
          );
        },
      );

  Widget _captureStrip() {
    final inventory = _captureInventory;
    if (inventory == null || !inventory.hasMultipleCaptures) {
      return const SizedBox.shrink();
    }
    final selectedId = _selectedCaptureId ?? '';
    CaptureInfo? selected;
    for (final capture in inventory.captures) {
      if (capture.id == selectedId) {
        selected = capture;
        break;
      }
    }
    return LayoutBuilder(
      builder: (context, constraints) {
        final wide = constraints.maxWidth >= 760;
        final caption = selected == null
            ? 'Combined offline captures; no cross-capture correlation is applied.'
            : 'Offline capture context · ${selected.provenanceSummary.isEmpty ? 'provenance unavailable' : selected.provenanceSummary}';
        return Card(
          key: const ValueKey('capture-selector'),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const _MicroLabel('CAPTURE SELECTION · OFFLINE ANALYSIS ONLY'),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 12,
                  runSpacing: 8,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    SizedBox(
                      width: wide ? 360 : double.infinity,
                      child: DropdownButtonFormField<String>(
                        key: const ValueKey('capture-filter'),
                        isExpanded: true,
                        initialValue: selectedId,
                        decoration: const InputDecoration(
                          labelText: 'Capture',
                          isDense: true,
                        ),
                        items: [
                          DropdownMenuItem<String>(
                            value: '',
                            child: Text(
                              inventory.captures.length == 1
                                  ? '${inventory.captures.first.displayName} · ${inventory.totalAlerts} alerts'
                                  : 'All captures · ${inventory.totalAlerts} alerts',
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                          for (final capture in inventory.captures)
                            DropdownMenuItem<String>(
                              value: capture.id,
                              child: Text(
                                capture.alertCountAvailable
                                    ? '${capture.displayName} · ${capture.alertCount} alerts'
                                    : '${capture.displayName} · count unavailable',
                                overflow: TextOverflow.ellipsis,
                              ),
                            ),
                        ],
                        onChanged: _loading ? null : _selectCapture,
                      ),
                    ),
                    ConstrainedBox(
                      constraints: BoxConstraints(
                        maxWidth: wide ? 520 : double.infinity,
                      ),
                      child: Text(
                        caption,
                        style: const TextStyle(
                          color: SocColors.textSecondary,
                          fontSize: 11,
                        ),
                      ),
                    ),
                  ],
                ),
                if (inventory.unassignedAlertCount > 0) ...[
                  const SizedBox(height: 8),
                  Text(
                    '${inventory.unassignedAlertCount} rows have no capture provenance and are excluded when a capture is selected.',
                    style: const TextStyle(
                      color: SocColors.medium,
                      fontSize: 11,
                    ),
                  ),
                ],
              ],
            ),
          ),
        );
      },
    );
  }

  Widget _header(bool wide, {required bool desktop}) {
    final connected = _health?.isAvailable ?? false;
    return Wrap(
      spacing: 12,
      runSpacing: 10,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        if (!desktop)
          IconButton(
            key: const ValueKey('open-navigation'),
            tooltip: 'Open navigation',
            onPressed: () => _scaffoldKey.currentState?.openDrawer(),
            icon: const Icon(Icons.menu_rounded),
          )
        else
          Container(
            width: 42,
            height: 42,
            decoration: BoxDecoration(
              color: SocColors.surface2,
              borderRadius: BorderRadius.circular(13),
              border: Border.all(color: SocColors.border),
            ),
            child: const Icon(
              Icons.analytics_outlined,
              color: SocColors.primary,
            ),
          ),
        SizedBox(
          width: wide ? 390 : 245,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'NETWORK TRAFFIC / DETECTION',
                style: TextStyle(
                  color: SocColors.textSecondary,
                  fontSize: 10,
                  fontWeight: FontWeight.w700,
                  letterSpacing: 1.25,
                ),
              ),
              const SizedBox(height: 4),
              Text.rich(
                TextSpan(
                  children: [
                    const TextSpan(text: 'SOC '),
                    TextSpan(
                      text: 'Command',
                      style: TextStyle(color: SocColors.primary),
                    ),
                    const TextSpan(text: ' Center'),
                  ],
                ),
                style: TextStyle(
                  fontSize: wide ? 25 : 20,
                  fontWeight: FontWeight.w800,
                  letterSpacing: -.35,
                ),
              ),
            ],
          ),
        ),
        _Connection(connected: connected, loading: _loading),
        IconButton(
          key: const ValueKey('refresh-button'),
          tooltip: 'Refresh dashboard',
          onPressed: _loading ? null : _loadDashboard,
          icon: const Icon(Icons.refresh),
        ),
      ],
    );
  }

  void _scrollToDashboardTop() {
    setState(() => _activeNavigation = 'dashboard');
    final target = _dashboardTopKey.currentContext;
    if (target != null) {
      Scrollable.ensureVisible(
        target,
        duration: const Duration(milliseconds: 260),
        curve: Curves.easeOutCubic,
        alignment: 0,
      );
    }
  }

  void _scrollToAlerts({bool closeDrawer = false}) {
    if (closeDrawer) Navigator.of(context).pop();
    setState(() => _activeNavigation = 'alerts');
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final target = _alertsPanelKey.currentContext;
      if (mounted && target != null) {
        Scrollable.ensureVisible(
          target,
          duration: const Duration(milliseconds: 260),
          curve: Curves.easeOutCubic,
          alignment: 0.04,
        );
      }
    });
  }

  void _scrollToNetworkAnalysis({bool closeDrawer = false}) {
    if (closeDrawer) Navigator.of(context).pop();
    setState(() => _activeNavigation = 'network');
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final target = _networkPanelKey.currentContext;
      if (mounted && target != null) {
        Scrollable.ensureVisible(
          target,
          duration: const Duration(milliseconds: 260),
          curve: Curves.easeOutCubic,
          alignment: 0.04,
        );
      }
    });
  }

  void _showAlertsForIp(String value, String column) {
    setState(() {
      _search.clear();
      _severity = null;
      _source = null;
      _ruleId = null;
      _ipFilterColumn = column;
      _ipFilterValue = value;
      _page = 1;
      _activeNavigation = 'alerts';
      _applyAlertView();
    });
    _scrollToAlertsPanel();
  }

  void _showAlertsForHostname(String value) {
    setState(() {
      _ipFilterColumn = null;
      _ipFilterValue = null;
      _search.text = value;
      _severity = null;
      _source = null;
      _ruleId = null;
      _page = 1;
      _activeNavigation = 'alerts';
      _applyAlertView();
    });
    _scrollToAlertsPanel();
  }

  void _clearIpFilter() {
    setState(() {
      _ipFilterColumn = null;
      _ipFilterValue = null;
      _page = 1;
      _applyAlertView();
    });
  }

  void _scrollToAlertsPanel() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final target = _alertsPanelKey.currentContext;
      if (mounted && target != null) {
        Scrollable.ensureVisible(
          target,
          duration: const Duration(milliseconds: 260),
          curve: Curves.easeOutCubic,
          alignment: 0.04,
        );
      }
    });
  }

  Widget _activityAndProjectFindings(bool wide) {
    final projectAlerts =
        _allAlerts
            .where(
              (alert) => alert.sourceTool.toLowerCase() == 'projectdetector',
            )
            .toList()
          ..sort(_compareNewest);
    final activity = _ActivityPanel(alerts: _allAlerts);
    final sourceCounts = <String, int>{};
    final destinationCounts = <String, int>{};
    final hostnameCounts = <String, int>{};
    final protocolCounts = <String, int>{};
    final ruleCounts = <String, int>{};
    final timestamps = <DateTime>[];
    for (final alert in _allAlerts) {
      final source = alert.srcIp.trim();
      if (source.isNotEmpty && source.toLowerCase() != 'unknown') {
        sourceCounts.update(source, (value) => value + 1, ifAbsent: () => 1);
      }
      final destination = alert.dstIp.trim();
      if (destination.isNotEmpty && destination.toLowerCase() != 'unknown') {
        destinationCounts.update(
          destination,
          (value) => value + 1,
          ifAbsent: () => 1,
        );
      }
      final hostname = alert.hostname.trim();
      if (hostname.isNotEmpty && hostname.toLowerCase() != 'unknown') {
        hostnameCounts.update(
          hostname,
          (value) => value + 1,
          ifAbsent: () => 1,
        );
      }
      final protocol = alert.protocol.trim();
      if (protocol.isNotEmpty && protocol.toLowerCase() != 'unknown') {
        protocolCounts.update(
          protocol,
          (value) => value + 1,
          ifAbsent: () => 1,
        );
      }
      final timestamp = alert.parsedTimestamp?.toUtc();
      if (timestamp != null) timestamps.add(timestamp);
      ruleCounts.update(alert.ruleId, (value) => value + 1, ifAbsent: () => 1);
    }
    String topOf(Map<String, int> counts) {
      if (counts.isEmpty) return 'Unavailable in source';
      final entry = counts.entries.reduce(
        (best, current) => current.value > best.value ? current : best,
      );
      return '${entry.key} · ${entry.value} alerts';
    }

    String two(int value) => value.toString().padLeft(2, '0');
    String window = 'No parseable timestamps';
    if (timestamps.isNotEmpty) {
      timestamps.sort();
      final first = timestamps.first;
      final last = timestamps.last;
      final firstText =
          '${first.year}-${two(first.month)}-${two(first.day)} '
          '${two(first.hour)}:${two(first.minute)} UTC';
      final lastText =
          first.year == last.year &&
              first.month == last.month &&
              first.day == last.day
          ? '${two(last.hour)}:${two(last.minute)} UTC'
          : '${last.year}-${two(last.month)}-${two(last.day)} '
                '${two(last.hour)}:${two(last.minute)} UTC';
      window = '$firstText → $lastText';
    }
    final project = Card(
      child: Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Dataset focus',
              style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
            ),
            const SizedBox(height: 4),
            const Text(
              'Derived from the loaded alert rows; counts are observations, not traffic volume or verdicts.',
              style: TextStyle(fontSize: 11, color: SocColors.textSecondary),
            ),
            const SizedBox(height: 12),
            _InspectorField(label: 'Observation window', value: window),
            _InspectorField(label: 'Top source IP', value: topOf(sourceCounts)),
            _InspectorField(
              label: 'Top destination IP',
              value: topOf(destinationCounts),
            ),
            _InspectorField(
              label: 'Top hostname / host',
              value: topOf(hostnameCounts),
            ),
            _InspectorField(
              label: 'Top protocol',
              value: topOf(protocolCounts),
            ),
            _InspectorField(
              label: 'Most frequent rule',
              value: topOf(ruleCounts),
            ),
            const Divider(height: 20),
            Text(
              '${projectAlerts.length} ProjectDetector findings in this dataset',
              style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
            ),
            if (projectAlerts.isEmpty)
              const Padding(
                padding: EdgeInsets.only(top: 4),
                child: Text(
                  'No ProjectDetector rows are present in the loaded bundle.',
                  style: TextStyle(
                    fontSize: 11,
                    color: SocColors.textSecondary,
                  ),
                ),
              )
            else
              for (final alert in projectAlerts.take(3))
                ListTile(
                  dense: true,
                  contentPadding: EdgeInsets.zero,
                  leading: const Icon(
                    Icons.rule_outlined,
                    size: 17,
                    color: SocColors.cyan,
                  ),
                  title: Text(
                    '${alert.ruleId} · ${alert.title}',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 12),
                  ),
                  subtitle: Text(
                    '${alert.severity} · ${alert.timestampUtc}',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 10),
                  ),
                  onTap: () => _showDetails(alert),
                ),
          ],
        ),
      ),
    );
    if (!wide) {
      return Column(children: [activity, const SizedBox(height: 12), project]);
    }
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Expanded(flex: 3, child: activity),
        const SizedBox(width: 14),
        Expanded(flex: 2, child: project),
      ],
    );
  }

  static const _networkHeaderStyle = TextStyle(
    color: SocColors.textSecondary,
    fontSize: 10,
    fontWeight: FontWeight.w700,
    letterSpacing: .6,
  );

  String _networkPercent(double value) {
    final text = value.toStringAsFixed(2).replaceFirst(RegExp(r'\.?0+$'), '');
    return '$text%';
  }

  String _networkTime(String? raw) {
    if (raw == null || raw.isEmpty) return '';
    final parsed = DateTime.tryParse(raw)?.toUtc();
    if (parsed == null) return '';
    String two(int value) => value.toString().padLeft(2, '0');
    return '${parsed.year}-${two(parsed.month)}-${two(parsed.day)} '
        '${two(parsed.hour)}:${two(parsed.minute)} UTC';
  }

  Widget _networkAnalysisPanel(bool wide) => KeyedSubtree(
    key: _networkPanelKey,
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const _SectionHeading(
          title: 'Network analysis',
          subtitle: 'IP, protocol and hostname statistics derived only from the loaded alert rows. Alert rows are not connections or traffic volume.',
        ),
        const SizedBox(height: 12),
        Card(
          key: const ValueKey('network-analysis-section'),
          child: Padding(
            padding: EdgeInsets.all(wide ? 20 : 14),
            child: _networkAnalysisBody(wide),
          ),
        ),
      ],
    ),
  );

  Widget _networkAnalysisBody(bool wide) {
    if (_networkError != null) {
      return KeyedSubtree(
        key: const ValueKey('network-analysis-error'),
        child: _InlineError(message: _networkError!, onRetry: _loadDashboard),
      );
    }
    final analysis = _networkAnalysis;
    if (analysis == null) {
      return _loading
          ? const _Loading(compact: true)
          : _networkEmptyState(
              'Network analysis was not returned by the API for this run.',
            );
    }
    final scope = analysis.scope;
    if (scope.totalAlerts == 0) {
      return _networkEmptyState(
        'The API returned zero alert rows, so no IP, protocol or hostname statistics can be computed.',
      );
    }
    final sourceTable = _networkIpSection(
      title: 'Top source IPs',
      subtitle: 'Alert rows where the value appears as src_ip.',
      emptyMessage: 'No alert row in this bundle has a source IP value.',
      keyPrefix: 'network-source-ip',
      ipColumn: 'src_ip',
      rows: analysis.sourceIps,
      note: 'One alert row can reference both an internal and an external endpoint; rows without a source IP are excluded from this list.',
    );
    final destinationTable = _networkIpSection(
      title: 'Top destination IPs',
      subtitle: 'Alert rows where the value appears as dst_ip.',
      emptyMessage: 'No alert row in this bundle has a destination IP value.',
      keyPrefix: 'network-destination-ip',
      ipColumn: 'dst_ip',
      rows: analysis.destinationIps,
      note:
          'These are not connection counts. Several alert rows can describe the same flow, and '
          '${scope.totalAlerts - scope.destinationIpMappedAlerts} row(s) without a destination field are excluded.',
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        _networkScopeStrip(analysis),
        const SizedBox(height: 10),
        Text(
          'Counting basis: alert rows, counted once as delivered by the unified bundle. '
          'No cross-source deduplication is applied because the bundle carries no reliable shared event key.',
          style: const TextStyle(
            fontSize: 10,
            color: SocColors.textSecondary,
            height: 1.5,
          ),
        ),
        const Divider(height: 28),
        if (wide)
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Expanded(child: sourceTable),
              const SizedBox(width: 24),
              Expanded(child: destinationTable),
            ],
          )
        else
          Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              sourceTable,
              const SizedBox(height: 20),
              destinationTable,
            ],
          ),
        const Divider(height: 28),
        _networkProtocolSection(analysis),
        const Divider(height: 28),
        _networkHostnameSection(analysis),
        const Divider(height: 28),
        _networkPairsSection(analysis),
        const Divider(height: 28),
        _networkObservations(analysis),
      ],
    );
  }

  Widget _networkScopeStrip(NetworkAnalysis analysis) {
    final scope = analysis.scope;
    final sources = scope.sourceCounts.entries.isEmpty
        ? 'No source labels'
        : scope.sourceCounts.entries
              .map((entry) => '${entry.key} ${entry.value}')
              .join(' · ');
    final first = _networkTime(scope.timestampFirst);
    final last = _networkTime(scope.timestampLast);
    final window = first.isEmpty || last.isEmpty
        ? 'Unavailable in source'
        : '$first → $last';
    return Wrap(
      spacing: 10,
      runSpacing: 10,
      children: [
        _networkMetricTile(
          'Alert rows',
          '${scope.totalAlerts}',
          sources,
          width: 200,
        ),
        _networkMetricTile(
          'Observed window',
          window,
          'Earliest → latest parseable timestamp',
          width: 300,
          valueSize: 12,
        ),
        _networkMetricTile(
          'Source IP mapped',
          '${scope.sourceIpMappedAlerts}/${scope.totalAlerts} rows',
          'Rows with a non-empty src_ip',
        ),
        _networkMetricTile(
          'Destination IP mapped',
          '${scope.destinationIpMappedAlerts}/${scope.totalAlerts} rows',
          'Rows with a non-empty dst_ip',
        ),
        _networkMetricTile(
          'Protocol mapped',
          '${scope.protocolMappedAlerts}/${scope.totalAlerts} rows',
          'Rows with an explicit protocol value',
        ),
        _networkMetricTile(
          'Named hostnames',
          '${scope.namedHostnameAlertCount} rows',
          'TLS SNI rows: ${scope.tlsSniAlertCount}',
        ),
      ],
    );
  }

  Widget _networkMetricTile(
    String label,
    String value,
    String caption, {
    double width = 220,
    double valueSize = 14,
  }) => Container(
    width: width,
    padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
    decoration: BoxDecoration(
      color: SocColors.secondary,
      borderRadius: BorderRadius.circular(12),
      border: Border.all(color: SocColors.border),
    ),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          label,
          style: const TextStyle(
            fontSize: 10,
            color: SocColors.textSecondary,
            fontWeight: FontWeight.w600,
          ),
        ),
        const SizedBox(height: 4),
        Text(
          value,
          style: TextStyle(fontSize: valueSize, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 2),
        Text(
          caption,
          style: const TextStyle(fontSize: 10, color: SocColors.textSecondary),
        ),
      ],
    ),
  );

  Widget _networkEmptyState(String message) => Padding(
    key: const ValueKey('network-analysis-empty'),
    padding: const EdgeInsets.symmetric(vertical: 18),
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Icon(
          Icons.info_outline,
          size: 16,
          color: SocColors.textSecondary,
        ),
        const SizedBox(width: 8),
        Expanded(
          child: Text(
            message,
            style: const TextStyle(
              fontSize: 11,
              color: SocColors.textSecondary,
              height: 1.5,
            ),
          ),
        ),
      ],
    ),
  );

  Widget _networkIpSection({
    required String title,
    required String subtitle,
    required String emptyMessage,
    required String keyPrefix,
    required String ipColumn,
    required List<NetworkValueCount> rows,
    required String note,
  }) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text(
        title,
        style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
      ),
      const SizedBox(height: 4),
      Text(
        subtitle,
        style: const TextStyle(fontSize: 11, color: SocColors.textSecondary),
      ),
      const SizedBox(height: 12),
      if (rows.isEmpty)
        _networkEmptyState(emptyMessage)
      else ...[
        const Row(
          children: [
            Expanded(flex: 5, child: Text('VALUE', style: _networkHeaderStyle)),
            Expanded(
              flex: 3,
              child: Text(
                'ALERT ROWS',
                textAlign: TextAlign.right,
                style: _networkHeaderStyle,
              ),
            ),
            Expanded(
              flex: 3,
              child: Text(
                'SHARE',
                textAlign: TextAlign.right,
                style: _networkHeaderStyle,
              ),
            ),
          ],
        ),
        const Divider(height: 12, color: SocColors.border),
        for (final row in rows.take(10)) ...[
          _networkClickableRow(
            keyPrefix: keyPrefix,
            value: row.value,
            middle: '${row.alertCount}',
            right: _networkPercent(row.percentOfTotal),
            tooltip: 'Filter alert rows where $ipColumn = ${row.value}',
            onTap: () => _showAlertsForIp(row.value, ipColumn),
          ),
          const Divider(height: 1, color: SocColors.border),
        ],
      ],
      const SizedBox(height: 10),
      Text(
        note,
        style: const TextStyle(
          fontSize: 10,
          color: SocColors.textSecondary,
          height: 1.5,
        ),
      ),
    ],
  );

  Widget _networkClickableRow({
    required String keyPrefix,
    required String value,
    required String middle,
    required String right,
    required String tooltip,
    required VoidCallback onTap,
  }) => InkWell(
    key: ValueKey('$keyPrefix-$value'),
    borderRadius: BorderRadius.circular(8),
    onTap: onTap,
    child: Tooltip(
      message: tooltip,
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 9),
        child: Row(
          children: [
            Expanded(
              flex: 5,
              child: Row(
                children: [
                  Flexible(
                    child: Text(
                      value,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                  const SizedBox(width: 5),
                  const Icon(
                    Icons.north_east_rounded,
                    size: 12,
                    color: SocColors.textSecondary,
                  ),
                ],
              ),
            ),
            Expanded(
              flex: 3,
              child: Text(
                middle,
                textAlign: TextAlign.right,
                style: const TextStyle(fontSize: 12),
              ),
            ),
            Expanded(
              flex: 3,
              child: Text(
                right,
                textAlign: TextAlign.right,
                style: const TextStyle(
                  fontSize: 11,
                  color: SocColors.textSecondary,
                ),
              ),
            ),
          ],
        ),
      ),
    ),
  );

  Widget _networkProtocolSection(NetworkAnalysis analysis) {
    final scope = analysis.scope;
    final unmapped = scope.totalAlerts - scope.protocolMappedAlerts;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Text(
          'Protocol distribution',
          style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 4),
        const Text(
          'Alert rows carrying an explicit protocol value.',
          style: TextStyle(fontSize: 11, color: SocColors.textSecondary),
        ),
        const SizedBox(height: 14),
        if (analysis.protocols.isEmpty)
          _networkEmptyState(
            'No alert row in this bundle carries a protocol value.',
          )
        else
          for (final protocol in analysis.protocols) ...[
            Row(
              children: [
                Expanded(
                  child: Text(
                    protocol.value,
                    style: const TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Flexible(
                  child: Text(
                    '${protocol.alertCount} rows · '
                    '${_networkPercent(protocol.percentOfMapped)} of mapped · '
                    '${_networkPercent(protocol.percentOfTotal)} of all rows',
                    textAlign: TextAlign.right,
                    style: const TextStyle(
                      fontSize: 11,
                      color: SocColors.textSecondary,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 6),
            ClipRRect(
              borderRadius: BorderRadius.circular(5),
              child: LinearProgressIndicator(
                value: (protocol.percentOfMapped / 100).clamp(0.0, 1.0),
                minHeight: 6,
                backgroundColor: SocColors.border,
                valueColor: const AlwaysStoppedAnimation(SocColors.primary),
              ),
            ),
            const SizedBox(height: 14),
          ],
        Text(
          'Denominator: ${scope.protocolMappedAlerts} of ${scope.totalAlerts} '
          'alert rows have a protocol value. $unmapped row(s) are counted as '
          'unmapped and are not assigned a default protocol.',
          style: const TextStyle(
            fontSize: 10,
            color: SocColors.textSecondary,
            height: 1.5,
          ),
        ),
      ],
    );
  }

  Widget _networkHostnameSection(NetworkAnalysis analysis) {
    final scope = analysis.scope;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Text(
          'Hostnames',
          style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 4),
        const Text(
          'Names observed in DNS queries, HTTP Host fields and TLS SNI, with their field source.',
          style: TextStyle(fontSize: 11, color: SocColors.textSecondary),
        ),
        const SizedBox(height: 12),
        if (analysis.hostnames.isEmpty)
          _networkEmptyState(
            'No named host value was found in DNS, HTTP Host or TLS SNI fields '
            'for this bundle.',
          )
        else ...[
          const Row(
            children: [
              Expanded(
                flex: 5,
                child: Text('VALUE', style: _networkHeaderStyle),
              ),
              Expanded(
                flex: 5,
                child: Text('FIELD SOURCE', style: _networkHeaderStyle),
              ),
              Expanded(
                flex: 2,
                child: Text(
                  'ROWS',
                  textAlign: TextAlign.right,
                  style: _networkHeaderStyle,
                ),
              ),
            ],
          ),
          const Divider(height: 12, color: SocColors.border),
          for (final host in analysis.hostnames.take(10)) ...[
            InkWell(
              key: ValueKey('network-hostname-${host.value}'),
              borderRadius: BorderRadius.circular(8),
              onTap: () => _showAlertsForHostname(host.value),
              child: Tooltip(
                message: 'Search all alert fields for ${host.value}',
                child: Padding(
                  padding: const EdgeInsets.symmetric(vertical: 9),
                  child: Row(
                    children: [
                      Expanded(
                        flex: 5,
                        child: Row(
                          children: [
                            Flexible(
                              child: Text(
                                host.value,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ),
                            const SizedBox(width: 5),
                            const Icon(
                              Icons.north_east_rounded,
                              size: 12,
                              color: SocColors.textSecondary,
                            ),
                          ],
                        ),
                      ),
                      Expanded(
                        flex: 5,
                        child: Text(
                          host.source,
                          style: const TextStyle(
                            fontSize: 11,
                            color: SocColors.textSecondary,
                          ),
                        ),
                      ),
                      Expanded(
                        flex: 2,
                        child: Text(
                          '${host.alertCount}',
                          textAlign: TextAlign.right,
                          style: const TextStyle(fontSize: 12),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
            const Divider(height: 1, color: SocColors.border),
          ],
        ],
        const SizedBox(height: 10),
        Text(
          '${scope.namedHostnameAlertCount} alert rows carry a named host; '
          '${scope.ipLiteralHostAlertCount} carry an IP literal in the host '
          'field (excluded from this list); ${scope.missingHostnameAlertCount} '
          'have no host value. TLS SNI fields appear in '
          '${scope.tlsSniAlertCount} alert rows.',
          style: const TextStyle(
            fontSize: 10,
            color: SocColors.textSecondary,
            height: 1.5,
          ),
        ),
        const SizedBox(height: 4),
        const Text(
          'HTTP Host, DNS query and TLS SNI values identify requested names, '
          'not the device behind them, and not a successful connection.',
          style: TextStyle(
            fontSize: 10,
            color: SocColors.textSecondary,
            height: 1.5,
          ),
        ),
      ],
    );
  }

  Widget _networkPairsSection(NetworkAnalysis analysis) {
    final total = analysis.scope.totalAlerts;
    if (analysis.pairs.isEmpty) {
      return _networkEmptyState(
        'No alert row contains both a source and a destination IP.',
      );
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Text(
          'Repeated source → destination pairs',
          style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 4),
        const Text(
          'Alert rows sharing the same src_ip and dst_ip. Direction is as '
          'reported by the detector, and a pair is not a connection count.',
          style: TextStyle(fontSize: 11, color: SocColors.textSecondary),
        ),
        const SizedBox(height: 12),
        for (final pair in analysis.pairs.take(6))
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 6),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    '${pair.sourceIp} → ${pair.destinationIp}',
                    style: const TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
                Flexible(
                  child: Text(
                    '${pair.alertCount} rows · '
                    '${_networkPercent(total == 0 ? 0 : pair.alertCount * 100 / total)}',
                    textAlign: TextAlign.right,
                    style: const TextStyle(
                      fontSize: 11,
                      color: SocColors.textSecondary,
                    ),
                  ),
                ),
              ],
            ),
          ),
      ],
    );
  }

  Widget _networkObservations(NetworkAnalysis analysis) {
    final total = analysis.scope.totalAlerts;
    final indicators = <(String, String)>[];
    if (analysis.pairs.isNotEmpty && total > 0) {
      final top = analysis.pairs.first;
      final share = top.alertCount * 100 / total;
      if (top.alertCount >= 2 && share >= 10) {
        indicators.add((
          '${top.sourceIp} → ${top.destinationIp} repeated in ${top.alertCount} alert rows',
          '${_networkPercent(share)} of the bundle shares this exact source '
              'and destination. Sustained repetition is why this pair '
              'warrants review; the counts alone do not establish intent, '
              'success or compromise.',
        ));
      }
    }
    if (analysis.topRules.isNotEmpty && total > 0) {
      final top = analysis.topRules.first;
      final share = top.alertCount * 100 / total;
      if (top.alertCount >= 2 && share >= 10) {
        final name = top.ruleName.trim();
        indicators.add((
          'Rule ${top.ruleId} produced ${top.alertCount} alert rows',
          '${name.isEmpty ? '' : '$name. '}'
              'This rule accounts for ${_networkPercent(share)} of alert rows. '
              'A repeated detector signature is an observation to validate '
              'against packet-level evidence, not a verdict.',
        ));
      }
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Text(
          'Network observations',
          style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 4),
        const Text(
          'Pattern summaries computed from the same rows. They are review '
          'prompts and keep suspicious indicators separate from confirmed '
          'findings.',
          style: TextStyle(fontSize: 11, color: SocColors.textSecondary),
        ),
        const SizedBox(height: 12),
        Container(
          width: double.infinity,
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: SocColors.medium.withValues(alpha: .08),
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: SocColors.medium.withValues(alpha: .25)),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Row(
                children: [
                  Icon(Icons.radar_outlined, size: 16, color: SocColors.medium),
                  SizedBox(width: 8),
                  Text(
                    'Suspicious indicators',
                    style: TextStyle(fontSize: 12, fontWeight: FontWeight.w700),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              if (indicators.isEmpty)
                const Text(
                  'No pair or rule repetition meets the review threshold '
                  '(at least two alert rows and 10% of the bundle).',
                  style: TextStyle(
                    fontSize: 11,
                    color: SocColors.textSecondary,
                    height: 1.5,
                  ),
                )
              else
                for (final (title, detail) in indicators)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          title,
                          style: const TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 2),
                        Text(
                          detail,
                          style: const TextStyle(
                            fontSize: 11,
                            color: SocColors.textSecondary,
                            height: 1.5,
                          ),
                        ),
                      ],
                    ),
                  ),
            ],
          ),
        ),
        const SizedBox(height: 10),
        Container(
          width: double.infinity,
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: SocColors.low.withValues(alpha: .06),
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: SocColors.low.withValues(alpha: .22)),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Row(
                children: [
                  Icon(
                    Icons.fact_check_outlined,
                    size: 16,
                    color: SocColors.low,
                  ),
                  SizedBox(width: 8),
                  Text(
                    'Confirmed findings',
                    style: TextStyle(fontSize: 12, fontWeight: FontWeight.w700),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              const Text(
                'None established by this dataset. The bundle contains alert '
                'rows only; confirming compromise, command-and-control or '
                'exfiltration would require corroborating host or payload '
                'evidence beyond these counts.',
                style: TextStyle(
                  fontSize: 11,
                  color: SocColors.textSecondary,
                  height: 1.5,
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _intelligencePanel() => Card(
    child: Container(
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(16),
        gradient: LinearGradient(
          colors: [SocColors.card, SocColors.primary.withValues(alpha: .16)],
          begin: Alignment.centerLeft,
          end: Alignment.centerRight,
        ),
      ),
      child: Row(
        children: [
          Container(
            width: 42,
            height: 42,
            decoration: BoxDecoration(
              color: SocColors.primary.withValues(alpha: .13),
              borderRadius: BorderRadius.circular(12),
            ),
            child: const Icon(
              Icons.travel_explore_outlined,
              color: SocColors.cyan,
            ),
          ),
          const SizedBox(width: 14),
          const Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Threat intelligence',
                  style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
                ),
                SizedBox(height: 4),
                Text(
                  'Dashboard statistics do not include reputation matches. Use Malware Intelligence for hash lookups and local analysis records.',
                  style: TextStyle(
                    color: SocColors.textSecondary,
                    fontSize: 11,
                    height: 1.4,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(width: 10),
          IconButton.filledTonal(
            key: const ValueKey('open-threat-intelligence-panel'),
            tooltip: 'Open Malware Intelligence',
            onPressed: _openMalwareIntelligence,
            icon: const Icon(Icons.arrow_forward_rounded),
          ),
        ],
      ),
    ),
  );
  Widget _recentDetections() {
    final recent = [..._allAlerts]..sort(_compareNewest);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Recent detections',
              style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
            ),
            const SizedBox(height: 4),
            const Text(
              'Latest alerts by parsed source timestamp.',
              style: TextStyle(fontSize: 11, color: SocColors.textSecondary),
            ),
            const SizedBox(height: 10),
            if (recent.isEmpty)
              const Text(
                'No alerts are available.',
                style: TextStyle(color: SocColors.textSecondary, fontSize: 12),
              )
            else
              for (final alert in recent.take(5))
                ListTile(
                  dense: true,
                  contentPadding: EdgeInsets.zero,
                  leading: _SeverityBadge(severity: alert.severity),
                  title: Text(
                    '${alert.sourceTool} · ${alert.ruleId}',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  subtitle: Text(
                    alert.timestampUtc,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 10,
                      color: SocColors.textSecondary,
                    ),
                  ),
                  trailing: const Icon(Icons.open_in_new, size: 16),
                  onTap: () => _showDetails(alert),
                ),
          ],
        ),
      ),
    );
  }

  void _openMalwareIntelligence({bool closeDrawer = false}) {
    if (closeDrawer) Navigator.of(context).pop();
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => MalwareIntelligenceScreen(
          apiClient: widget.apiClient,
          onNavigateToAlerts: _scrollToAlerts,
        ),
      ),
    );
  }

  Widget _summary(double width) {
    final stats = _stats!;
    final high = stats.severityCount('high');
    final medium = stats.severityCount('medium');
    final low = stats.severityCount('low');
    final knownSeverity = high + medium + low;
    final countsAvailable =
        stats.sourceCountsAvailable && stats.severityCountsAvailable;
    final overview = Card(
      key: const ValueKey('command-total-card'),
      child: Padding(
        padding: const EdgeInsets.all(22),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const _MicroLabel('TOTAL ALERTS'),
            const SizedBox(height: 6),
            Text(
              stats.totalAlertsAvailable ? '${stats.totalAlerts}' : '—',
              key: const ValueKey('total-alert-value'),
              style: TextStyle(
                color: SocColors.primary,
                fontSize: width >= 1320
                    ? 92
                    : width >= 760
                    ? 70
                    : 56,
                height: 1,
                fontWeight: FontWeight.w800,
                letterSpacing: -3,
              ),
            ),
            const SizedBox(height: 16),
            if (countsAvailable && knownSeverity > 0)
              ClipRRect(
                borderRadius: BorderRadius.circular(5),
                child: SizedBox(
                  height: 10,
                  child: Row(
                    children: [
                      if (high > 0)
                        Expanded(
                          flex: high,
                          child: ColoredBox(color: SocColors.high),
                        ),
                      if (medium > 0)
                        Expanded(
                          flex: medium,
                          child: ColoredBox(color: SocColors.medium),
                        ),
                      if (low > 0)
                        Expanded(
                          flex: low,
                          child: ColoredBox(color: SocColors.low),
                        ),
                    ],
                  ),
                ),
              )
            else
              const Text(
                'Severity distribution unavailable',
                style: TextStyle(color: SocColors.textSecondary, fontSize: 11),
              ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 14,
              runSpacing: 6,
              children: [
                _LegendCount('HIGH', high, SocColors.highText),
                _LegendCount('MEDIUM', medium, SocColors.medium),
                _LegendCount('LOW', low, SocColors.low),
              ],
            ),
          ],
        ),
      ),
    );

    final sourceCounts = stats.sourceCounts;
    final kpis = LayoutBuilder(
      builder: (context, constraints) {
        final gap = 10.0;
        final tileWidth = (constraints.maxWidth - gap) / 2;
        return Wrap(
          spacing: gap,
          runSpacing: gap,
          children: [
            SizedBox(
              width: tileWidth,
              child: _CommandKpi(
                label: 'HIGH',
                value: stats.severityCountsAvailable ? '$high' : '—',
                color: SocColors.high,
                background: SocColors.highBackground,
              ),
            ),
            SizedBox(
              width: tileWidth,
              child: _CommandKpi(
                label: 'MEDIUM',
                value: stats.severityCountsAvailable ? '$medium' : '—',
                color: SocColors.medium,
                background: SocColors.mediumBackground,
              ),
            ),
            SizedBox(
              width: tileWidth,
              child: _CommandKpi(
                label: 'LOW',
                value: stats.severityCountsAvailable ? '$low' : '—',
                color: SocColors.low,
                background: SocColors.low.withValues(alpha: .09),
              ),
            ),
            SizedBox(
              width: tileWidth,
              child: _SourceKpi(
                counts: sourceCounts,
                available: stats.sourceCountsAvailable,
              ),
            ),
          ],
        );
      },
    );
    return LayoutBuilder(
      builder: (context, constraints) {
        if (constraints.maxWidth >= 980) {
          return Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Expanded(flex: 4, child: overview),
              const SizedBox(width: 14),
              Expanded(flex: 6, child: kpis),
            ],
          );
        }
        return Column(
          children: [
            overview,
            const SizedBox(height: 12),
            kpis,
            if (!stats.sourceCountsAvailable || !stats.severityCountsAvailable)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Align(
                  alignment: Alignment.centerLeft,
                  child: Text(
                    [
                      if (!stats.sourceCountsAvailable)
                        'Source counts unavailable',
                      if (!stats.severityCountsAvailable)
                        'severity counts unavailable',
                    ].join(' · '),
                    style: const TextStyle(
                      color: SocColors.textSecondary,
                      fontSize: 10,
                    ),
                  ),
                ),
              ),
          ],
        );
      },
    );
  }

  Widget _pipelineStrip() {
    final stats = _stats!;
    final zeek = stats.sourceCounts['Zeek'];
    final suricata = stats.sourceCounts['Suricata'];
    final stages = <Widget>[
      const _PipelineStage('PCAP'),
      const _PipelineArrow(),
      const _PipelineStage('Wireshark'),
      const _PipelineArrow(),
      _PipelineStage(
        stats.sourceCountsAvailable && zeek != null
            ? 'Zeek · $zeek'
            : 'Zeek · unavailable',
      ),
      const _PipelineArrow(),
      _PipelineStage(
        stats.sourceCountsAvailable && suricata != null
            ? 'Suricata · $suricata'
            : 'Suricata · unavailable',
      ),
      const _PipelineArrow(),
      _PipelineStage(
        'RITA',
        caution: true,
        tooltip:
            'RITA 4.8.2 was run offline on the baseline capture and produced a '
            'beacon-SNI score of 0.968 for 58 connections. No RITA API or UI '
            'integration exists; ${_selectedCaptureId == null ? 'the loaded dataset' : 'the selected capture'} '
            'was not processed by RITA. The score is an investigation lead, '
            'not confirmed C2.',
      ),
      const _PipelineArrow(),
      const _PipelineStage('IOCs'),
      const _PipelineArrow(),
      const _PipelineStage('MITRE ATT&CK'),
      const _PipelineArrow(),
      const _PipelineStage('Report'),
    ];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const _MicroLabel('ANALYSIS WORKFLOW · STAGES, NOT AUTOMATION STATUS'),
        const SizedBox(height: 8),
        SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          child: Row(children: stages),
        ),
      ],
    );
  }

  Widget _workbench(bool wide) => LayoutBuilder(
    builder: (context, constraints) {
      if (constraints.maxWidth < 1060) return _alertsPanel(wide);
      return Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Expanded(flex: 7, child: _alertsPanel(wide)),
          const SizedBox(width: 14),
          Expanded(flex: 3, child: _investigationPanel()),
        ],
      );
    },
  );

  Widget _investigationPanel() {
    final alert = _selectedAlert;
    return Card(
      key: const ValueKey('investigation-inspector'),
      child: Padding(
        padding: const EdgeInsets.all(18),
        child: alert == null
            ? const _InspectorEmpty()
            : Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      const Icon(
                        Icons.manage_search,
                        color: SocColors.cyan,
                        size: 19,
                      ),
                      const SizedBox(width: 8),
                      const Expanded(
                        child: Text(
                          'Investigation focus',
                          style: TextStyle(
                            fontSize: 15,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                      ),
                      _SeverityBadge(severity: alert.severity),
                    ],
                  ),
                  const SizedBox(height: 15),
                  Text(
                    alert.title,
                    key: const ValueKey('inspector-alert-title'),
                    style: const TextStyle(
                      fontSize: 16,
                      fontWeight: FontWeight.w700,
                      height: 1.35,
                    ),
                  ),
                  const SizedBox(height: 10),
                  Wrap(
                    spacing: 7,
                    runSpacing: 7,
                    children: [
                      _SourceTag(source: alert.sourceTool),
                      _InspectorTag(label: alert.ruleId),
                    ],
                  ),
                  const SizedBox(height: 14),
                  _InspectorField(
                    label: 'Observed at (UTC)',
                    value: alert.timestampUtc,
                  ),
                  _InspectorField(
                    label: 'Source',
                    value: _missing(alert.srcIp),
                  ),
                  _InspectorField(
                    label: 'Destination',
                    value: _destination(alert),
                  ),
                  _InspectorField(
                    label: 'Protocol',
                    value: _missing(alert.protocol),
                  ),
                  const Divider(height: 22),
                  const Text(
                    'Evidence references',
                    style: TextStyle(fontSize: 12, fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 7),
                  if (alert.evidenceRefs.isEmpty)
                    const Text(
                      'No row-level evidence reference was returned.',
                      style: TextStyle(
                        fontSize: 11,
                        color: SocColors.textSecondary,
                      ),
                    )
                  else
                    for (final reference in alert.evidenceRefs.take(4))
                      Padding(
                        padding: const EdgeInsets.only(bottom: 6),
                        child: SelectableText(
                          reference,
                          style: const TextStyle(
                            fontFamily: 'JetBrains Mono',
                            fontFamilyFallback: ['Consolas', 'monospace'],
                            fontSize: 10,
                            color: SocColors.cyan,
                            height: 1.4,
                          ),
                        ),
                      ),
                  if (alert.evidenceRefs.length > 4)
                    Text(
                      '+${alert.evidenceRefs.length - 4} more references in full details',
                      style: const TextStyle(
                        fontSize: 10,
                        color: SocColors.textSecondary,
                      ),
                    ),
                  const SizedBox(height: 14),
                  SizedBox(
                    width: double.infinity,
                    child: FilledButton.tonalIcon(
                      key: const ValueKey('open-inspector-details'),
                      onPressed: () => _showDetails(alert),
                      icon: const Icon(Icons.open_in_new, size: 16),
                      label: const Text('Open full investigation'),
                    ),
                  ),
                  const SizedBox(height: 12),
                  const Text(
                    'Source-linked evidence supports review; it does not establish causality or compromise by itself.',
                    style: TextStyle(
                      fontSize: 10,
                      color: SocColors.textSecondary,
                      height: 1.4,
                    ),
                  ),
                ],
              ),
      ),
    );
  }

  Widget _distributions(bool wide) {
    final stats = _stats!;
    final severityValues = [
      _BarEntry('High', stats.severityCount('high'), SocColors.high),
      _BarEntry('Medium', stats.severityCount('medium'), SocColors.medium),
      _BarEntry('Low', stats.severityCount('low'), SocColors.low),
      if (stats.severityCounts.containsKey('unknown'))
        _BarEntry(
          'Unknown',
          stats.severityCount('unknown'),
          SocColors.textSecondary,
        ),
    ];
    final severitySum = stats.severityCounts.values.fold<int>(
      0,
      (a, b) => a + b,
    );
    final sourceSum = stats.sourceCounts.values.fold<int>(0, (a, b) => a + b);
    final severity = _Distribution(
      title: 'Severity distribution',
      subtitle: 'Alert counts by severity',
      total: stats.totalAlerts,
      unavailableMessage:
          !stats.totalAlertsAvailable || !stats.severityCountsAvailable
          ? 'Severity counts are unavailable in the API response.'
          : null,
      integrityWarning:
          stats.totalAlertsAvailable &&
              stats.severityCountsAvailable &&
              severitySum != stats.totalAlerts
          ? 'Returned severity counts sum to $severitySum; API total is ${stats.totalAlerts}.'
          : null,
      entries: severityValues,
    );
    final sources = _Distribution(
      title: 'Alert sources',
      subtitle: 'Signals from each detection tool',
      total: stats.totalAlerts,
      unavailableMessage:
          !stats.totalAlertsAvailable || !stats.sourceCountsAvailable
          ? 'Source counts are unavailable in the API response.'
          : null,
      integrityWarning:
          stats.totalAlertsAvailable &&
              stats.sourceCountsAvailable &&
              sourceSum != stats.totalAlerts
          ? 'Returned source counts sum to $sourceSum; API total is ${stats.totalAlerts}.'
          : null,
      entries: stats.sourceCounts.entries
          .map(
            (entry) => _BarEntry(entry.key, entry.value, switch (entry.key
                .toLowerCase()) {
              'suricata' => SocColors.native,
              'zeek' => SocColors.zeek,
              'projectdetector' => SocColors.project,
              _ => SocColors.textSecondary,
            }),
          )
          .toList(),
    );
    if (!wide) {
      return Column(children: [severity, const SizedBox(height: 12), sources]);
    }
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Expanded(child: severity),
        const SizedBox(width: 14),
        Expanded(child: sources),
      ],
    );
  }

  Widget _alertsPanel(bool wide) => LayoutBuilder(
    builder: (context, constraints) {
      final tableLayout = constraints.maxWidth >= 900;
      return Card(
        key: _alertsPanelKey,
        child: Padding(
          padding: EdgeInsets.all(wide ? 20 : 14),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  const Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'Alert queue',
                          key: ValueKey('alert-queue-heading'),
                          style: TextStyle(
                            fontSize: 18,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                        SizedBox(height: 4),
                        Text(
                          'Review candidate alerts and supporting network evidence.',
                          style: TextStyle(
                            color: SocColors.textSecondary,
                            fontSize: 12,
                          ),
                        ),
                      ],
                    ),
                  ),
                  if (_loading && _stats != null)
                    const SizedBox(
                      width: 18,
                      height: 18,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    ),
                ],
              ),
              const SizedBox(height: 18),
              _filters(wide),
              const SizedBox(height: 12),
              Wrap(
                spacing: 12,
                runSpacing: 6,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(
                    '${_matchingAlerts.length} matching of $_totalAlerts total alerts',
                    key: const ValueKey('matching-alert-count'),
                    style: const TextStyle(
                      color: SocColors.textPrimary,
                      fontSize: 12,
                    ),
                  ),
                  if (_ipFilterValue != null)
                    TextButton.icon(
                      key: const ValueKey('clear-ip-filter'),
                      onPressed: _clearIpFilter,
                      icon: const Icon(Icons.alt_route, size: 16),
                      label: Text(
                        '${_ipFilterColumn ?? 'ip'} = ${_ipFilterValue!}',
                      ),
                    ),
                  if (_hasFilters)
                    TextButton.icon(
                      key: const ValueKey('clear-all-filters'),
                      onPressed: _clearFilters,
                      icon: const Icon(Icons.filter_alt_off_outlined, size: 16),
                      label: const Text('Clear all filters'),
                    ),
                  OutlinedButton.icon(
                    key: const ValueKey('export-alerts-csv'),
                    onPressed: _matchingAlerts.isEmpty ? null : _exportCsv,
                    icon: const Icon(Icons.download_outlined, size: 17),
                    label: Text('Export CSV (${_matchingAlerts.length})'),
                  ),
                ],
              ),
              if (_error != null) ...[
                const SizedBox(height: 14),
                _InlineError(message: _error!, onRetry: _loadDashboard),
              ],
              const SizedBox(height: 14),
              if (_loading && _allAlerts.isEmpty)
                const _Loading(compact: true)
              else if (_visibleAlerts.isEmpty)
                _Empty(
                  noAlerts: _allAlerts.isEmpty,
                  hasFilters: _hasFilters,
                  onClear: _clearFilters,
                )
              else if (tableLayout)
                _table(_visibleAlerts, onSelect: _selectAlert)
              else
                _mobileList(_visibleAlerts),
              if (_matchingAlerts.isNotEmpty) ...[
                const Divider(height: 28, color: SocColors.border),
                _pagination(_pageInfo),
              ],
            ],
          ),
        ),
      );
    },
  );

  Widget _filters(bool wide) {
    final severityOptions =
        <String>{
          'critical',
          'high',
          'medium',
          'low',
          'informational',
          ...?_stats?.severityCounts.keys,
        }.toList()..sort(
          (left, right) => _severityRank(left).compareTo(_severityRank(right)),
        );
    final sourceOptions = <String>{
      'Suricata',
      'Zeek',
      'ProjectDetector',
      ...?_stats?.sourceCounts.keys,
    }.toList()..sort();
    final search = SizedBox(
      width: wide ? 300 : double.infinity,
      child: TextField(
        key: const ValueKey('alerts-search'),
        controller: _search,
        onChanged: _onSearchChanged,
        textInputAction: TextInputAction.search,
        decoration: InputDecoration(
          hintText: 'Search title, rule, IP, port, protocol...',
          prefixIcon: const Icon(Icons.search),
          suffixIcon: _search.text.isEmpty
              ? null
              : IconButton(
                  key: const ValueKey('clear-search'),
                  tooltip: 'Clear search',
                  onPressed: _clearSearch,
                  icon: const Icon(Icons.close, size: 18),
                ),
          isDense: true,
        ),
      ),
    );
    final severity = SizedBox(
      width: wide ? 165 : double.infinity,
      child: DropdownButtonFormField<String>(
        key: const ValueKey('severity-filter'),
        isExpanded: true,
        initialValue: _severity ?? '',
        decoration: const InputDecoration(labelText: 'Severity', isDense: true),
        items: [
          const DropdownMenuItem(value: '', child: Text('All severities')),
          for (final value in severityOptions)
            DropdownMenuItem(
              value: value,
              child: Text(value[0].toUpperCase() + value.substring(1)),
            ),
        ],
        onChanged: (value) =>
            _setFilters(severity: value, source: _source, ruleId: _ruleId),
      ),
    );
    final source = SizedBox(
      width: wide ? 165 : double.infinity,
      child: DropdownButtonFormField<String>(
        key: const ValueKey('source-filter'),
        isExpanded: true,
        initialValue: _source ?? '',
        decoration: const InputDecoration(labelText: 'Source', isDense: true),
        items: [
          const DropdownMenuItem(value: '', child: Text('All sources')),
          for (final value in sourceOptions)
            DropdownMenuItem(
              value: value,
              child: Text(
                value == 'ProjectDetector' ? 'Project detector' : value,
              ),
            ),
        ],
        onChanged: (value) =>
            _setFilters(severity: _severity, source: value, ruleId: _ruleId),
      ),
    );
    final sorting = SizedBox(
      width: wide ? 190 : double.infinity,
      child: DropdownButtonFormField<_AlertSort>(
        key: const ValueKey('sort-filter'),
        isExpanded: true,
        initialValue: _sort,
        decoration: const InputDecoration(labelText: 'Sort by', isDense: true),
        items: const [
          DropdownMenuItem(
            value: _AlertSort.newest,
            child: Text('Newest first'),
          ),
          DropdownMenuItem(
            value: _AlertSort.severity,
            child: Text('Severity (high first)'),
          ),
        ],
        onChanged: (value) {
          if (value != null) _setSort(value);
        },
      ),
    );
    final rules = SizedBox(
      width: wide ? 190 : double.infinity,
      child: DropdownButtonFormField<String>(
        key: const ValueKey('rule-filter'),
        isExpanded: true,
        initialValue: _ruleId ?? '',
        decoration: const InputDecoration(labelText: 'Rule ID', isDense: true),
        items: [
          const DropdownMenuItem(value: '', child: Text('All rules')),
          for (final id
              in (_stats?.ruleCounts.keys.toList() ?? const <String>[])..sort())
            DropdownMenuItem(
              value: id,
              child: Text(id, overflow: TextOverflow.ellipsis),
            ),
        ],
        onChanged: (value) =>
            _setFilters(severity: _severity, source: _source, ruleId: value),
      ),
    );
    if (!wide) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          search,
          const SizedBox(height: 10),
          severity,
          const SizedBox(height: 10),
          source,
          const SizedBox(height: 10),
          sorting,
          const SizedBox(height: 10),
          rules,
        ],
      );
    }
    return Wrap(
      spacing: 10,
      runSpacing: 10,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [search, severity, source, rules, sorting],
    );
  }

  Widget _table(List<Alert> alerts, {required ValueChanged<Alert> onSelect}) =>
      LayoutBuilder(
        builder: (context, constraints) => SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          child: ConstrainedBox(
            constraints: BoxConstraints(minWidth: constraints.maxWidth),
            child: DataTable(
              headingRowHeight: 42,
              dataRowMinHeight: 58,
              dataRowMaxHeight: 70,
              columnSpacing: 24,
              headingTextStyle: const TextStyle(
                color: SocColors.textSecondary,
                fontSize: 11,
                fontWeight: FontWeight.w700,
              ),
              columns: const [
                DataColumn(label: Text('SEVERITY')),
                DataColumn(label: Text('SOURCE / RULE')),
                DataColumn(label: Text('SUMMARY')),
                DataColumn(label: Text('SOURCE IP')),
                DataColumn(label: Text('DESTINATION')),
                DataColumn(label: Text('CONFIDENCE')),
              ],
              rows: alerts
                  .map(
                    (alert) => DataRow(
                      key: ValueKey('alert-row-${alert.alertId}'),
                      selected: alert.alertId == _selectedAlert?.alertId,
                      onSelectChanged: (_) => onSelect(alert),
                      cells: [
                        DataCell(_SeverityBadge(severity: alert.severity)),
                        DataCell(
                          SizedBox(
                            width: 150,
                            child: Column(
                              mainAxisAlignment: MainAxisAlignment.center,
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  alert.sourceTool,
                                  style: const TextStyle(
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                Text(
                                  alert.ruleId,
                                  style: const TextStyle(
                                    color: SocColors.textSecondary,
                                    fontSize: 11,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                        DataCell(
                          SizedBox(
                            width: 290,
                            child: Text(
                              alert.title,
                              maxLines: 2,
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                        ),
                        DataCell(Text(_missing(alert.srcIp))),
                        DataCell(Text(_destination(alert))),
                        DataCell(_Confidence(confidence: alert.confidence)),
                      ],
                    ),
                  )
                  .toList(),
            ),
          ),
        ),
      );

  Widget _mobileList(List<Alert> alerts) => Column(
    children: alerts
        .map(
          (alert) => Container(
            key: ValueKey('alert-row-${alert.alertId}'),
            margin: const EdgeInsets.only(bottom: 8),
            child: Material(
              color: SocColors.secondary,
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(12),
                side: const BorderSide(color: SocColors.border),
              ),
              clipBehavior: Clip.antiAlias,
              child: ListTile(
                onTap: () {
                  _selectAlert(alert);
                  _showDetails(alert);
                },
                title: Text(
                  alert.title,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                ),
                subtitle: Padding(
                  padding: const EdgeInsets.only(top: 8),
                  child: Wrap(
                    spacing: 8,
                    runSpacing: 7,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      _SeverityBadge(severity: alert.severity),
                      Text(
                        alert.sourceTool,
                        style: const TextStyle(color: SocColors.textPrimary),
                      ),
                      Text(
                        alert.ruleId,
                        style: const TextStyle(color: SocColors.textSecondary),
                      ),
                      Text(
                        alert.srcIp,
                        style: const TextStyle(color: SocColors.textSecondary),
                      ),
                    ],
                  ),
                ),
                trailing: const Icon(
                  Icons.chevron_right,
                  color: SocColors.textSecondary,
                ),
              ),
            ),
          ),
        )
        .toList(),
  );
  Widget _pagination(Pagination pagination) {
    final first = pagination.total == 0
        ? 0
        : (pagination.page - 1) * pagination.pageSize + 1;
    final last = math.min(
      pagination.page * pagination.pageSize,
      pagination.total,
    );
    return Wrap(
      alignment: WrapAlignment.spaceBetween,
      crossAxisAlignment: WrapCrossAlignment.center,
      runSpacing: 8,
      children: [
        Text(
          'Showing $first-$last of ${pagination.total}',
          style: const TextStyle(color: SocColors.textSecondary, fontSize: 12),
        ),
        Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            IconButton(
              tooltip: 'Previous page',
              onPressed: pagination.page > 1
                  ? () => _goToPage(pagination.page - 1)
                  : null,
              icon: const Icon(Icons.chevron_left),
            ),
            Text('${pagination.page} / ${pagination.totalPages}'),
            IconButton(
              tooltip: 'Next page',
              onPressed: pagination.page < pagination.totalPages
                  ? () => _goToPage(pagination.page + 1)
                  : null,
              icon: const Icon(Icons.chevron_right),
            ),
          ],
        ),
      ],
    );
  }

  String _missing(String value) =>
      value.isEmpty || value.toLowerCase() == 'unknown'
      ? 'Unavailable in source'
      : value;

  String _destination(Alert alert) =>
      alert.dstPort == null || alert.dstPort.toString().isEmpty
      ? _missing(alert.dstIp)
      : '${_missing(alert.dstIp)}:${alert.dstPort}';
}

class _Connection extends StatelessWidget {
  const _Connection({required this.connected, required this.loading});
  final bool connected;
  final bool loading;

  @override
  Widget build(BuildContext context) {
    final color = connected ? SocColors.low : SocColors.high;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 8),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.1),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withValues(alpha: 0.35)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          loading
              ? SizedBox(
                  width: 9,
                  height: 9,
                  child: CircularProgressIndicator(
                    strokeWidth: 1.5,
                    color: color,
                  ),
                )
              : Icon(Icons.circle, size: 8, color: color),
          const SizedBox(width: 7),
          Text(
            loading
                ? 'Checking API'
                : connected
                ? 'API connected'
                : 'API unavailable',
            style: TextStyle(
              color: color,
              fontSize: 11,
              fontWeight: FontWeight.w700,
            ),
          ),
        ],
      ),
    );
  }
}

class _SectionHeading extends StatelessWidget {
  const _SectionHeading({required this.title, required this.subtitle});

  final String title;
  final String subtitle;

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text(title, style: Theme.of(context).textTheme.titleLarge),
      const SizedBox(height: 3),
      Text(
        subtitle,
        style: Theme.of(context).textTheme.bodySmall?.copyWith(fontSize: 12),
      ),
    ],
  );
}

class _InspectorEmpty extends StatelessWidget {
  const _InspectorEmpty();
  @override
  Widget build(BuildContext context) => const Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Icon(Icons.manage_search, color: SocColors.cyan),
      SizedBox(height: 12),
      Text(
        'Select an alert to inspect',
        style: TextStyle(fontWeight: FontWeight.w700),
      ),
      SizedBox(height: 6),
      Text(
        'Choose a row in the queue to review attribution, network fields, and evidence references.',
        style: TextStyle(
          color: SocColors.textSecondary,
          fontSize: 11,
          height: 1.5,
        ),
      ),
    ],
  );
}

class _SourceTag extends StatelessWidget {
  const _SourceTag({required this.source});
  final String source;
  @override
  Widget build(BuildContext context) {
    final color = switch (source.toLowerCase()) {
      'suricata' => SocColors.native,
      'zeek' => SocColors.zeek,
      'projectdetector' => SocColors.project,
      _ => SocColors.textSecondary,
    };
    return _InspectorTag(label: source, color: color);
  }
}

class _InspectorTag extends StatelessWidget {
  const _InspectorTag({
    required this.label,
    this.color = SocColors.textSecondary,
  });
  final String label;
  final Color color;
  @override
  Widget build(BuildContext context) => Container(
    constraints: const BoxConstraints(maxWidth: 230),
    padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 5),
    decoration: BoxDecoration(
      color: color.withValues(alpha: .10),
      borderRadius: BorderRadius.circular(8),
      border: Border.all(color: color.withValues(alpha: .30)),
    ),
    child: Text(
      label,
      maxLines: 1,
      overflow: TextOverflow.ellipsis,
      style: TextStyle(color: color, fontSize: 10, fontWeight: FontWeight.w700),
    ),
  );
}

class _InspectorField extends StatelessWidget {
  const _InspectorField({required this.label, required this.value});
  final String label;
  final String value;
  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.only(bottom: 9),
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SizedBox(
          width: 100,
          child: Text(
            label,
            style: const TextStyle(
              color: SocColors.textSecondary,
              fontSize: 10,
            ),
          ),
        ),
        Expanded(
          child: SelectableText(
            value,
            style: const TextStyle(fontSize: 10, height: 1.4),
          ),
        ),
      ],
    ),
  );
}

class _BarEntry {
  const _BarEntry(this.label, this.value, this.color);
  final String label;
  final int value;
  final Color color;
}

class _Distribution extends StatelessWidget {
  const _Distribution({
    required this.title,
    required this.subtitle,
    required this.total,
    required this.entries,
    this.unavailableMessage,
    this.integrityWarning,
  });
  final String title;
  final String subtitle;
  final int total;
  final List<_BarEntry> entries;
  final String? unavailableMessage;
  final String? integrityWarning;

  @override
  Widget build(BuildContext context) => Card(
    child: Padding(
      padding: const EdgeInsets.all(18),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            title,
            style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 4),
          Text(
            subtitle,
            style: const TextStyle(
              fontSize: 11,
              color: SocColors.textSecondary,
            ),
          ),
          if (integrityWarning != null) ...[
            const SizedBox(height: 10),
            Text(
              integrityWarning!,
              style: const TextStyle(color: SocColors.medium, fontSize: 11),
            ),
          ],
          const SizedBox(height: 16),
          if (unavailableMessage != null)
            Text(
              unavailableMessage!,
              style: const TextStyle(
                color: SocColors.textSecondary,
                fontSize: 12,
              ),
            )
          else
            ...entries.map((entry) {
              final fraction = total == 0
                  ? 0.0
                  : (entry.value / total).clamp(0.0, 1.0);
              return Padding(
                padding: const EdgeInsets.only(bottom: 12),
                child: Column(
                  children: [
                    Row(
                      children: [
                        Expanded(
                          child: Row(
                            children: [
                              Container(
                                width: 7,
                                height: 7,
                                decoration: BoxDecoration(
                                  color: entry.color,
                                  shape: BoxShape.circle,
                                ),
                              ),
                              const SizedBox(width: 8),
                              Text(
                                entry.label,
                                style: const TextStyle(fontSize: 12),
                              ),
                            ],
                          ),
                        ),
                        Text(
                          entry.value.toString(),
                          style: const TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 6),
                    ClipRRect(
                      borderRadius: BorderRadius.circular(5),
                      child: LinearProgressIndicator(
                        value: fraction,
                        minHeight: 5,
                        backgroundColor: SocColors.border,
                        valueColor: AlwaysStoppedAnimation(entry.color),
                      ),
                    ),
                  ],
                ),
              );
            }),
        ],
      ),
    ),
  );
}

class _ActivityPanel extends StatelessWidget {
  const _ActivityPanel({required this.alerts});
  final List<Alert> alerts;

  @override
  Widget build(BuildContext context) {
    final timestamps = <DateTime>[];
    for (final alert in alerts) {
      final timestamp = alert.parsedTimestamp?.toUtc();
      if (timestamp != null) timestamps.add(timestamp);
    }
    final counts = <DateTime, int>{};
    String bucketName = 'daily';
    String Function(DateTime) labelFor = (value) =>
        '${value.month}/${value.day}';

    if (timestamps.isNotEmpty) {
      timestamps.sort();
      final span = timestamps.last.difference(timestamps.first);
      late final Duration bucket;
      if (span <= const Duration(hours: 2)) {
        bucket = const Duration(minutes: 10);
        bucketName = '10-minute';
        labelFor = (value) =>
            '${value.hour.toString().padLeft(2, '0')}:'
            '${value.minute.toString().padLeft(2, '0')}';
      } else if (span <= const Duration(hours: 36)) {
        bucket = const Duration(hours: 1);
        bucketName = 'hourly';
        labelFor = (value) => '${value.hour.toString().padLeft(2, '0')}:00';
      } else {
        bucket = const Duration(days: 1);
      }
      DateTime bucketOf(DateTime value) {
        if (bucket.inDays >= 1) {
          return DateTime.utc(value.year, value.month, value.day);
        }
        return DateTime.utc(
          value.year,
          value.month,
          value.day,
          value.hour,
          (value.minute ~/ bucket.inMinutes) * bucket.inMinutes,
        );
      }

      for (final timestamp in timestamps) {
        counts.update(
          bucketOf(timestamp),
          (value) => value + 1,
          ifAbsent: () => 1,
        );
      }
    }

    final buckets = counts.keys.toList()..sort();
    final visible = buckets.length > 12
        ? buckets.sublist(buckets.length - 12)
        : buckets;
    final maximum = visible.isEmpty
        ? 1
        : visible.map((bucket) => counts[bucket]!).reduce(math.max);
    final parseableCount = counts.values.fold<int>(0, (a, b) => a + b);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Observed alert volume',
              style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
            ),
            const SizedBox(height: 4),
            Text(
              'Counts from returned alert timestamps by UTC $bucketName bucket · not network traffic volume',
              style: const TextStyle(
                fontSize: 11,
                color: SocColors.textSecondary,
              ),
            ),
            const SizedBox(height: 18),
            if (visible.isEmpty)
              const Text(
                'No parseable alert timestamps are available for this dataset.',
                style: TextStyle(color: SocColors.textSecondary, fontSize: 12),
              )
            else ...[
              SizedBox(
                height: 112,
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.end,
                  children: [
                    for (final bucket in visible)
                      Expanded(
                        child: Padding(
                          padding: const EdgeInsets.symmetric(horizontal: 4),
                          child: Column(
                            mainAxisAlignment: MainAxisAlignment.end,
                            children: [
                              Text(
                                '${counts[bucket]}',
                                style: const TextStyle(
                                  fontSize: 10,
                                  color: SocColors.textPrimary,
                                ),
                              ),
                              const SizedBox(height: 5),
                              Container(
                                height: math.max(
                                  4,
                                  66 * counts[bucket]! / maximum,
                                ),
                                decoration: BoxDecoration(
                                  color: SocColors.primary,
                                  borderRadius: BorderRadius.circular(5),
                                ),
                              ),
                              const SizedBox(height: 7),
                              Text(
                                labelFor(bucket),
                                style: const TextStyle(
                                  fontSize: 9,
                                  color: SocColors.textSecondary,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                  ],
                ),
              ),
              const SizedBox(height: 8),
              Text(
                '$parseableCount alerts with parseable timestamps across ${counts.length} $bucketName bucket${counts.length == 1 ? '' : 's'}',
                style: const TextStyle(
                  fontSize: 11,
                  color: SocColors.textSecondary,
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _SeverityBadge extends StatelessWidget {
  const _SeverityBadge({required this.severity});
  final String severity;

  @override
  Widget build(BuildContext context) {
    final color = SocColors.severity(severity);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 5),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withValues(alpha: 0.35)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (severity.toLowerCase() == 'critical' ||
              severity.toLowerCase() == 'high') ...[
            Icon(Icons.priority_high_rounded, size: 12, color: color),
            const SizedBox(width: 2),
          ],
          Text(
            severity.toUpperCase(),
            style: TextStyle(
              color: color,
              fontSize: 9,
              fontWeight: FontWeight.w800,
              letterSpacing: 0.6,
            ),
          ),
        ],
      ),
    );
  }
}

class _Confidence extends StatelessWidget {
  const _Confidence({required this.confidence});
  final String confidence;

  @override
  Widget build(BuildContext context) => Text(
    'Confidence: ${confidence.isEmpty ? 'unknown' : confidence}',
    style: const TextStyle(color: SocColors.textPrimary, fontSize: 11),
  );
}

class _Loading extends StatelessWidget {
  const _Loading({this.compact = false});
  final bool compact;

  @override
  Widget build(BuildContext context) => Padding(
    padding: EdgeInsets.symmetric(vertical: compact ? 36 : 100),
    child: const Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          CircularProgressIndicator(),
          SizedBox(height: 14),
          Text(
            'Loading unified alerts...',
            style: TextStyle(color: SocColors.textSecondary),
          ),
        ],
      ),
    ),
  );
}

class _Empty extends StatelessWidget {
  const _Empty({
    required this.noAlerts,
    required this.hasFilters,
    required this.onClear,
  });
  final bool noAlerts;
  final bool hasFilters;
  final VoidCallback onClear;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 44),
    child: Center(
      child: Column(
        children: [
          Icon(
            noAlerts ? Icons.inbox_outlined : Icons.search_off,
            size: 30,
            color: SocColors.textSecondary,
          ),
          const SizedBox(height: 10),
          Text(
            noAlerts
                ? 'No candidate alerts are available.'
                : 'No alerts match the current search and filters.',
            textAlign: TextAlign.center,
          ),
          const SizedBox(height: 4),
          Text(
            noAlerts
                ? 'Check the configured alerts file and refresh.'
                : 'Adjust your search or clear filters to see more alerts.',
            textAlign: TextAlign.center,
            style: const TextStyle(
              color: SocColors.textSecondary,
              fontSize: 12,
            ),
          ),
          if (hasFilters) ...[
            const SizedBox(height: 8),
            TextButton.icon(
              onPressed: onClear,
              icon: const Icon(Icons.filter_alt_off_outlined, size: 16),
              label: const Text('Clear search and filters'),
            ),
          ],
        ],
      ),
    ),
  );
}

class _StatusPanel extends StatelessWidget {
  const _StatusPanel({
    required this.icon,
    required this.title,
    required this.message,
    required this.action,
    required this.onRetry,
  });
  final IconData icon;
  final String title;
  final String message;
  final String action;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 90, horizontal: 20),
    child: Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 440),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, color: SocColors.medium, size: 38),
            const SizedBox(height: 12),
            Text(
              title,
              style: const TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
            ),
            const SizedBox(height: 8),
            Text(
              message,
              textAlign: TextAlign.center,
              style: const TextStyle(color: SocColors.textSecondary),
            ),
            const SizedBox(height: 16),
            FilledButton.icon(
              onPressed: onRetry,
              icon: const Icon(Icons.refresh),
              label: Text(action),
            ),
          ],
        ),
      ),
    ),
  );
}

class _InlineError extends StatelessWidget {
  const _InlineError({required this.message, required this.onRetry});
  final String message;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) => Container(
    width: double.infinity,
    padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
    decoration: BoxDecoration(
      color: SocColors.critical.withValues(alpha: 0.12),
      borderRadius: BorderRadius.circular(10),
      border: Border.all(color: SocColors.critical.withValues(alpha: 0.4)),
    ),
    child: Row(
      children: [
        const Icon(
          Icons.warning_amber_rounded,
          color: SocColors.critical,
          size: 18,
        ),
        const SizedBox(width: 8),
        Expanded(child: Text(message, style: const TextStyle(fontSize: 12))),
        TextButton(onPressed: onRetry, child: const Text('Retry')),
      ],
    ),
  );
}

class AlertDetailsDialog extends StatefulWidget {
  const AlertDetailsDialog({
    super.key,
    required this.alert,
    required this.loadDetails,
    required this.loadTriage,
    this.loadExplanation = _aiUnavailable,
  });
  final Alert alert;
  final Future<Alert> Function() loadDetails;
  final Future<AlertTriage> Function() loadTriage;
  final Future<AIExplanation> Function() loadExplanation;

  @override
  State<AlertDetailsDialog> createState() => _AlertDetailsDialogState();
}

class _AlertDetailsDialogState extends State<AlertDetailsDialog> {
  late Future<Alert> _details;
  AlertTriage? _triage;
  Object? _triageError;
  bool _triageLoading = false;
  AIExplanation? _aiResult;
  Object? _aiError;
  bool _aiLoading = false;

  @override
  void initState() {
    super.initState();
    _details = widget.loadDetails();
    _loadTriage();
  }

  // A single in-flight request: repeated taps cannot submit duplicates.
  Future<void> _loadTriage() async {
    if (_triageLoading) return;
    _triageLoading = true;
    try {
      final value = await widget.loadTriage();
      if (!mounted) return;
      setState(() {
        _triage = value;
        _triageError = null;
        _triageLoading = false;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _triageError = error;
        _triageLoading = false;
      });
    }
  }

  Future<void> _loadAI() async {
    if (_aiLoading) return;
    _aiLoading = true;
    try {
      final value = await widget.loadExplanation();
      if (!mounted) return;
      setState(() {
        _aiResult = value;
        _aiError = null;
        _aiLoading = false;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _aiError = error;
        _aiLoading = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final width = MediaQuery.sizeOf(context).width;
    return AlertDialog(
      backgroundColor: SocColors.card,
      titlePadding: const EdgeInsets.fromLTRB(22, 20, 12, 0),
      contentPadding: const EdgeInsets.fromLTRB(22, 12, 22, 8),
      title: Row(
        children: [
          const Icon(
            Icons.fact_check_outlined,
            color: SocColors.primary,
            size: 21,
          ),
          const SizedBox(width: 10),
          const Expanded(
            child: Text('Alert details', style: TextStyle(fontSize: 18)),
          ),
          IconButton(
            tooltip: 'Close details',
            onPressed: () => Navigator.of(context).pop(),
            icon: const Icon(Icons.close, size: 20),
          ),
        ],
      ),
      content: SizedBox(
        width: math.min(width - 64, 700),
        child: FutureBuilder<Alert>(
          future: _details,
          builder: (context, snapshot) {
            if (snapshot.connectionState == ConnectionState.waiting) {
              return const SizedBox(
                height: 160,
                child: Center(child: CircularProgressIndicator()),
              );
            }
            final alert = snapshot.data ?? widget.alert;
            return SingleChildScrollView(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  if (snapshot.hasError)
                    const Padding(
                      padding: EdgeInsets.only(bottom: 10),
                      child: Text(
                        'Could not refresh details; showing the loaded alert.',
                        style: TextStyle(color: SocColors.medium, fontSize: 11),
                      ),
                    ),
                  Text(
                    alert.title,
                    style: const TextStyle(
                      fontSize: 16,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  const SizedBox(height: 10),
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: SocColors.secondary,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: SocColors.border),
                    ),
                    child: Text(
                      alert.sourceTool.toLowerCase() == 'projectdetector'
                          ? 'ProjectDetector heuristic candidate. This rule match requires analyst validation and is not proof of compromise.'
                          : 'Native ${alert.sourceTool} rule observation. A signature match is evidence for review, not by itself proof of compromise or causality.',
                      style: const TextStyle(
                        color: SocColors.textPrimary,
                        fontSize: 12,
                      ),
                    ),
                  ),
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      _SeverityBadge(severity: alert.severity),
                      _Confidence(confidence: alert.confidence),
                    ],
                  ),
                  const SizedBox(height: 18),
                  _DetailRow(
                    label: 'Alert ID',
                    value: alert.alertId,
                    onCopy: () => _copy('Alert ID', alert.alertId),
                  ),
                  _DetailRow(label: 'Capture ID', value: alert.captureId),
                  _DetailRow(
                    label: 'Capture SHA-256',
                    value: alert.captureSha256,
                  ),
                  _DetailRow(label: 'Analysis run', value: alert.analysisRunId),
                  _DetailRow(label: 'Source tool', value: alert.sourceTool),
                  _DetailRow(label: 'Alert origin', value: alert.alertOrigin),
                  _DetailRow(
                    label: 'Detection engine',
                    value: alert.detectionEngine,
                  ),
                  _DetailRow(
                    label: 'Rule ID',
                    value: alert.ruleId,
                    onCopy: () => _copy('Rule ID', alert.ruleId),
                  ),
                  _DetailRow(
                    label: 'Rule name / signature',
                    value: alert.ruleName,
                  ),
                  _DetailRow(
                    label: 'Timestamp (UTC)',
                    value: alert.timestampUtc,
                  ),
                  _DetailRow(
                    label: 'Source IP',
                    value: alert.srcIp,
                    onCopy: _canCopy(alert.srcIp)
                        ? () => _copy('Source IP', alert.srcIp)
                        : null,
                  ),
                  _DetailRow(
                    label: 'Source port',
                    value: alert.srcPort?.toString() ?? '',
                  ),
                  _DetailRow(
                    label: 'Destination IP',
                    value: alert.dstIp,
                    onCopy: _canCopy(alert.dstIp)
                        ? () => _copy('Destination IP', alert.dstIp)
                        : null,
                  ),
                  _DetailRow(
                    label: 'Destination port',
                    value: alert.dstPort?.toString() ?? '',
                  ),
                  _DetailRow(label: 'Protocol', value: alert.protocol),
                  _DetailRow(label: 'Category', value: alert.category),
                  _DetailRow(
                    label: 'Hostname',
                    value: alert.hostname,
                    onCopy: _canCopy(alert.hostname)
                        ? () => _copy('Hostname', alert.hostname)
                        : null,
                  ),
                  _DetailRow(
                    label: 'URL',
                    value: alert.url,
                    onCopy: _canCopy(alert.url)
                        ? () => _copy('URL', alert.url)
                        : null,
                  ),
                  ..._sourceIdentifierRows(alert),
                  if (alert.evidenceRefs.isNotEmpty)
                    _DetailRow(
                      label: 'Evidence references',
                      value: alert.evidenceRefs.join('\n'),
                    ),
                  if (alert.relatedEvents.isNotEmpty)
                    _DetailRow(
                      label: 'Related events',
                      value: const JsonEncoder.withIndent('  ')
                          .convert(alert.relatedEvents),
                    ),
                  if (alert.relatedEvents.isNotEmpty)
                    const Padding(
                      padding: EdgeInsets.only(top: 6),
                      child: Text(
                        'Related events are source-linked records; temporal proximity alone does not establish causality.',
                        style: TextStyle(
                          color: SocColors.textSecondary,
                          fontSize: 11,
                        ),
                      ),
                    ),
                  if (alert.hasSourceFields) ...[
                    const SizedBox(height: 16),
                    const Text(
                      'Source event fields',
                      style: TextStyle(fontWeight: FontWeight.w700),
                    ),
                    const SizedBox(height: 4),
                    const Text(
                      'Structured fields parsed from the evidence record. Blank values are not mapped by this source.',
                      style: TextStyle(
                        color: SocColors.textSecondary,
                        fontSize: 11,
                      ),
                    ),
                    const SizedBox(height: 6),
                    ..._sourceEventFieldRows(alert),
                  ],
                  const SizedBox(height: 12),
                  Row(
                    children: [
                      const Expanded(
                        child: Text(
                          'Raw evidence',
                          style: TextStyle(fontWeight: FontWeight.w700),
                        ),
                      ),
                      if (alert.evidence.isNotEmpty)
                        IconButton(
                          tooltip: 'Copy raw evidence',
                          onPressed: () =>
                              _copy('Raw evidence', alert.evidence),
                          icon: const Icon(Icons.copy, size: 16),
                        ),
                    ],
                  ),
                  const SizedBox(height: 7),
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: SocColors.secondary,
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: SelectableText(
                      alert.evidence.isEmpty
                          ? 'No evidence text provided.'
                          : alert.evidence,
                      style: const TextStyle(
                        fontFamily: 'JetBrains Mono',
                        fontFamilyFallback: ['Consolas', 'monospace'],
                        fontSize: 11,
                        height: 1.5,
                        color: SocColors.textPrimary,
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),
                  _TriageSection(
                    triage: _triage,
                    error: _triageError,
                    loading: _triageLoading,
                    onRetry: () => setState(_loadTriage),
                  ),
                  const SizedBox(height: 16),
                  _AISection(
                    result: _aiResult,
                    error: _aiError,
                    loading: _aiLoading,
                    onAnalyze: () => setState(_loadAI),
                  ),
                  const SizedBox(height: 12),
                  const Text(
                    'Candidate alert for investigation; not proof of compromise.',
                    style: TextStyle(
                      color: SocColors.textSecondary,
                      fontSize: 11,
                    ),
                  ),
                ],
              ),
            );
          },
        ),
      ),
    );
  }

  List<Widget> _sourceIdentifierRows(Alert alert) {
    final rows = <Widget>[];
    if (alert.isSuricata) {
      final flowId = alert.suricataFlowId;
      if (flowId.isNotEmpty) {
        rows.add(
          _DetailRow(
            label: 'Suricata Flow ID',
            value: flowId,
            onCopy: () => _copy('Suricata Flow ID', flowId),
          ),
        );
      }
      final signatureId = alert.signatureId;
      if (signatureId.isNotEmpty) {
        rows.add(
          _DetailRow(
            label: 'Signature ID',
            value: signatureId,
            onCopy: () => _copy('Signature ID', signatureId),
          ),
        );
      }
    } else if (alert.isZeek) {
      final uid = alert.zeekConnectionUid;
      if (uid.isNotEmpty) {
        rows.add(
          _DetailRow(
            label: 'Zeek Connection UID',
            value: uid,
            onCopy: () => _copy('Zeek Connection UID', uid),
          ),
        );
      }
    } else if (alert.uid.isNotEmpty) {
      rows.add(
        _DetailRow(
          label: 'Connection UID',
          value: alert.uid,
          onCopy: () => _copy('Connection UID', alert.uid),
        ),
      );
    }
    if (alert.correlation.isNotEmpty) {
      rows.add(_DetailRow(label: 'Correlation', value: alert.correlation));
    }
    if (alert.relatedRuleId.isNotEmpty) {
      rows.add(_DetailRow(label: 'Related rule', value: alert.relatedRuleId));
    }
    if (alert.relatedFuid.isNotEmpty) {
      rows.add(_DetailRow(label: 'Related file UID', value: alert.relatedFuid));
    }
    if (alert.relatedUid.isNotEmpty) {
      rows.add(
        _DetailRow(label: 'Related connection UID', value: alert.relatedUid),
      );
    }
    return rows;
  }

  List<Widget> _sourceEventFieldRows(Alert alert) {
    final rows = <Widget>[];
    if (alert.isSuricata) {
      final gidRevision = [
        alert.sourceField('gid'),
        alert.sourceField('revision'),
      ].where((value) => value.isNotEmpty).join(' / ');
      if (gidRevision.isNotEmpty) {
        rows.add(_DetailRow(label: 'GID / revision', value: gidRevision));
      }
      final priority = alert.sourceField('suricata_priority');
      if (priority.isNotEmpty) {
        rows.add(_DetailRow(label: 'Suricata priority', value: priority));
      }
      final severity = alert.sourceField('signature_severity');
      if (severity.isNotEmpty) {
        rows.add(_DetailRow(label: 'Signature severity', value: severity));
      }
      final action = alert.sourceField('action');
      if (action.isNotEmpty) {
        rows.add(_DetailRow(label: 'Action', value: action));
      }
      final flowBytes = [
        alert.sourceField('flow_bytes_toserver'),
        alert.sourceField('flow_bytes_toclient'),
      ].where((value) => value.isNotEmpty).join(' / ');
      if (flowBytes.isNotEmpty) {
        rows.add(
          _DetailRow(
            label: 'Flow bytes (to server / to client)',
            value: flowBytes,
          ),
        );
      }
      final http = [
        alert.sourceField('http_method'),
        alert.sourceField('http_status'),
      ].where((value) => value.isNotEmpty).join(' / ');
      if (http.isNotEmpty) {
        rows.add(_DetailRow(label: 'HTTP method / status', value: http));
      }
    } else {
      const fieldsAlreadyShown = {
        'source_tool',
        'signature',
        'category',
        'protocol',
        'hostname',
        'http_url',
        'src_port',
        'dst_port',
      };
      for (final entry in alert.sourceFields.entries) {
        if (fieldsAlreadyShown.contains(entry.key)) continue;
        final value = _formatSourceFieldValue(entry.value);
        if (value.isEmpty) continue;
        rows.add(_DetailRow(label: _sourceFieldLabel(entry.key), value: value));
      }
    }
    if (rows.isEmpty) {
      rows.add(
        const Text(
          'No additional structured fields are present in this evidence record.',
          style: TextStyle(color: SocColors.textSecondary, fontSize: 11),
        ),
      );
    }
    return rows;
  }

  static String _formatSourceFieldValue(Object? value) {
    if (value == null) return '';
    if (value is String) return value;
    if (value is num || value is bool) return value.toString();
    return jsonEncode(value);
  }

  static String _sourceFieldLabel(String key) {
    const labels = {
      'signature_id': 'Signature ID',
      'flow_id': 'Flow ID',
      'gid': 'GID',
      'revision': 'Revision',
      'suricata_priority': 'Suricata priority',
      'signature_severity': 'Signature severity',
      'flow_bytes_toserver': 'Flow bytes to server',
      'flow_bytes_toclient': 'Flow bytes to client',
      'http_method': 'HTTP method',
      'http_status': 'HTTP status',
      'rpc_operations': 'RPC operations',
    };
    return labels[key] ??
        key
            .split('_')
            .where((part) => part.isNotEmpty)
            .map((part) => '${part[0].toUpperCase()}${part.substring(1)}')
            .join(' ');
  }

  bool _canCopy(String value) =>
      value.isNotEmpty && value.toLowerCase() != 'unknown';

  Future<void> _copy(String label, String value) async {
    try {
      await Clipboard.setData(ClipboardData(text: value));
      if (!mounted) return;
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text('$label copied')));
    } on Exception {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Copy is unavailable in this browser.')),
      );
    }
  }
}

class _TriageSection extends StatelessWidget {
  const _TriageSection({
    required this.triage,
    required this.error,
    required this.loading,
    required this.onRetry,
  });

  final AlertTriage? triage;
  final Object? error;
  final bool loading;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    Widget body;
    if (loading) {
      body = const Padding(
        padding: EdgeInsets.symmetric(vertical: 12),
        child: SizedBox(
          height: 18,
          width: 18,
          child: CircularProgressIndicator(strokeWidth: 2),
        ),
      );
    } else if (error != null) {
      final status = error is ApiException
          ? (error as ApiException).statusCode
          : null;
      final message = status == 404
          ? 'Triage is not available for this alert.'
          : 'Could not load triage. '
                    '${error is ApiException ? (error as ApiException).message : ''}'
                .trim();
      body = _InlineError(message: message, onRetry: onRetry);
    } else if (triage != null) {
      body = _TriageBody(triage: triage!);
    } else {
      body = const SizedBox.shrink();
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Text(
          'Evidence-backed triage',
          style: TextStyle(fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 4),
        const Text(
          'Deterministic summary of fields already present in this alert. It is not a verdict.',
          style: TextStyle(color: SocColors.textSecondary, fontSize: 11),
        ),
        const SizedBox(height: 8),
        body,
      ],
    );
  }
}

class _TriageBody extends StatelessWidget {
  const _TriageBody({required this.triage});

  final AlertTriage triage;

  Widget _bullet(String text, {Color color = SocColors.textPrimary}) => Padding(
    padding: const EdgeInsets.only(bottom: 2),
    child: Text('• $text', style: TextStyle(fontSize: 11, color: color)),
  );

  @override
  Widget build(BuildContext context) => Container(
    width: double.infinity,
    padding: const EdgeInsets.all(12),
    decoration: BoxDecoration(
      color: SocColors.secondary,
      borderRadius: BorderRadius.circular(10),
      border: Border.all(color: SocColors.border),
    ),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Wrap(
          spacing: 8,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            _TriageChip(label: triage.riskPriority.toUpperCase()),
            if (triage.priorityGuidance.isNotEmpty)
              Text(
                triage.priorityGuidance,
                style: const TextStyle(fontSize: 12),
              ),
          ],
        ),
        if (triage.assessment.isNotEmpty) ...[
          const SizedBox(height: 8),
          Text(
            triage.assessment,
            style: const TextStyle(
              color: SocColors.textSecondary,
              fontSize: 11,
            ),
          ),
        ],
        if (triage.observedFacts.isNotEmpty) ...[
          const SizedBox(height: 10),
          const Text(
            'Observed facts',
            style: TextStyle(fontWeight: FontWeight.w700, fontSize: 12),
          ),
          const SizedBox(height: 4),
          ...triage.observedFacts.map(
            (fact) => Padding(
              padding: const EdgeInsets.only(bottom: 2),
              child: Text(
                '${fact.label}: ${fact.value}',
                style: const TextStyle(fontSize: 11),
              ),
            ),
          ),
        ],
        if (triage.missingContext.isNotEmpty) ...[
          const SizedBox(height: 10),
          const Text(
            'Missing context',
            style: TextStyle(fontWeight: FontWeight.w700, fontSize: 12),
          ),
          const SizedBox(height: 4),
          ...triage.missingContext.map(_bullet),
        ],
        if (triage.recommendedSteps.isNotEmpty) ...[
          const SizedBox(height: 10),
          const Text(
            'Recommended review steps',
            style: TextStyle(fontWeight: FontWeight.w700, fontSize: 12),
          ),
          const SizedBox(height: 4),
          ...triage.recommendedSteps.map(_bullet),
        ],
        if (triage.limitations.isNotEmpty) ...[
          const SizedBox(height: 10),
          const Text(
            'Triage limitations',
            style: TextStyle(fontWeight: FontWeight.w700, fontSize: 12),
          ),
          const SizedBox(height: 4),
          ...triage.limitations.map(
            (item) => _bullet(item, color: SocColors.textSecondary),
          ),
        ],
      ],
    ),
  );
}

class _TriageChip extends StatelessWidget {
  const _TriageChip({required this.label});

  final String label;

  @override
  Widget build(BuildContext context) {
    final color = switch (label.toLowerCase()) {
      'critical' || 'high' => SocColors.critical,
      'medium' => SocColors.medium,
      'low' => SocColors.low,
      _ => SocColors.textSecondary,
    };
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(6),
        border: Border.all(color: color.withValues(alpha: 0.45)),
      ),
      child: Text(
        label,
        style: TextStyle(
          color: color,
          fontSize: 10,
          fontWeight: FontWeight.w700,
          letterSpacing: 0.6,
        ),
      ),
    );
  }
}

Future<AIExplanation> _aiUnavailable() async {
  throw const ApiException('AI analysis is not available in this view.');
}

class _AISection extends StatelessWidget {
  const _AISection({
    required this.result,
    required this.error,
    required this.loading,
    required this.onAnalyze,
  });

  final AIExplanation? result;
  final Object? error;
  final bool loading;
  final VoidCallback onAnalyze;

  String _message(Object value) {
    if (value is! ApiException) {
      return 'AI analysis failed. Check the API and retry.';
    }
    switch (value.code) {
      case 'alert_not_found':
        return 'Alert not found.';
      case 'ai_busy':
        return 'Another AI analysis is running. Retry in a moment.';
      case 'ai_provider_unavailable':
        return 'The local AI model is unavailable. Start Ollama and retry.';
      case 'ai_timeout':
      case 'request_timeout':
        return 'AI analysis took too long. Retry shortly.';
      default:
        return value.message;
    }
  }

  @override
  Widget build(BuildContext context) {
    final r = result;
    final lines = <Widget>[];
    if (loading) {
      lines.add(
        const Text(
          'Analyzing locally... this can take 30-60 seconds.',
          style: TextStyle(fontSize: 11),
        ),
      );
    } else if (error != null) {
      lines.add(Text(_message(error!), style: const TextStyle(fontSize: 11)));
      lines.add(TextButton(onPressed: onAnalyze, child: const Text('Retry')));
    } else if (r != null) {
      lines.add(Text(r.summary, style: const TextStyle(fontSize: 12)));
      for (final fact in r.verifiedFacts) {
        lines.add(Text('- $fact', style: const TextStyle(fontSize: 11)));
      }
      for (final claim in r.unverifiedClaims) {
        lines.add(
          Text(
            '- UNVERIFIED: ${claim.claim}',
            style: const TextStyle(fontSize: 11, color: SocColors.medium),
          ),
        );
      }
      if (r.interpretation.isNotEmpty) {
        lines.add(
          Text(
            r.interpretation,
            style: const TextStyle(
              fontSize: 11,
              color: SocColors.textSecondary,
            ),
          ),
        );
      }
      for (final step in r.recommendedSteps) {
        lines.add(Text('- $step', style: const TextStyle(fontSize: 11)));
      }
      for (final mitre in r.mitreAttack) {
        lines.add(
          Text(
            '${mitre.mapping} (supported: ${mitre.supported})',
            style: const TextStyle(fontSize: 11, color: SocColors.medium),
          ),
        );
      }
      lines.add(
        Text(
          'Confidence: ${r.confidence}',
          style: const TextStyle(fontSize: 11),
        ),
      );
      for (final limit in r.limitations) {
        lines.add(
          Text(
            '- $limit',
            style: const TextStyle(
              fontSize: 11,
              color: SocColors.textSecondary,
            ),
          ),
        );
      }
    } else {
      lines.add(
        const Text(
          'Optional. Runs only when you ask.',
          style: TextStyle(fontSize: 11, color: SocColors.textSecondary),
        ),
      );
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Wrap(
          spacing: 8,
          runSpacing: 6,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            const Text(
              'AI Investigation',
              style: TextStyle(fontWeight: FontWeight.w700),
            ),
            const Text(
              'AI-GENERATED',
              style: TextStyle(fontSize: 9, color: SocColors.primary),
            ),
            FilledButton.tonalIcon(
              key: const ValueKey('ai-analyze'),
              onPressed: loading ? null : onAnalyze,
              icon: const Icon(Icons.auto_awesome, size: 16),
              label: const Text('Analyze with AI'),
            ),
          ],
        ),
        const SizedBox(height: 4),
        const Text(
          'Runs the local model on this alert only; 30-60 seconds expected.',
          style: TextStyle(color: SocColors.textSecondary, fontSize: 11),
        ),
        const SizedBox(height: 8),
        ...lines,
      ],
    );
  }
}

class _DetailRow extends StatelessWidget {
  const _DetailRow({required this.label, required this.value, this.onCopy});
  final String label;
  final String value;
  final VoidCallback? onCopy;

  String get _displayValue => value.isEmpty || value.toLowerCase() == 'unknown'
      ? 'Not present in source'
      : value;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 5),
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SizedBox(
          width: 142,
          child: Text(
            label,
            style: const TextStyle(
              color: SocColors.textSecondary,
              fontSize: 12,
            ),
          ),
        ),
        Expanded(
          child: SelectableText(
            _displayValue,
            style: const TextStyle(fontSize: 12),
          ),
        ),
        if (onCopy != null)
          IconButton(
            tooltip: 'Copy $label',
            onPressed: onCopy,
            visualDensity: VisualDensity.compact,
            padding: EdgeInsets.zero,
            constraints: const BoxConstraints(minWidth: 32, minHeight: 32),
            icon: const Icon(Icons.copy, size: 14),
          ),
      ],
    ),
  );
}

class _MicroLabel extends StatelessWidget {
  const _MicroLabel(this.text);
  final String text;
  @override
  Widget build(BuildContext context) => Text(
    text.toUpperCase(),
    style: const TextStyle(
      color: SocColors.textSecondary,
      fontFamily: 'JetBrains Mono',
      fontFamilyFallback: ['Consolas', 'monospace'],
      fontSize: 10,
      fontWeight: FontWeight.w700,
      letterSpacing: 1.3,
    ),
  );
}

class _LegendCount extends StatelessWidget {
  const _LegendCount(this.label, this.count, this.color);
  final String label;
  final int count;
  final Color color;
  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Container(
        width: 7,
        height: 7,
        decoration: BoxDecoration(color: color, shape: BoxShape.circle),
      ),
      const SizedBox(width: 6),
      Text(
        '$label  $count',
        style: TextStyle(
          color: color,
          fontFamily: 'JetBrains Mono',
          fontFamilyFallback: ['Consolas', 'monospace'],
          fontSize: 11,
          fontWeight: FontWeight.w700,
        ),
      ),
    ],
  );
}

class _CommandKpi extends StatelessWidget {
  const _CommandKpi({
    required this.label,
    required this.value,
    required this.color,
    required this.background,
  });
  final String label;
  final String value;
  final Color color;
  final Color background;
  @override
  Widget build(BuildContext context) => Card(
    child: Container(
      height: 112,
      padding: const EdgeInsets.all(15),
      decoration: BoxDecoration(
        color: background,
        borderRadius: BorderRadius.circular(18),
        border: Border.all(color: color.withValues(alpha: .45)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Text(
            label,
            style: TextStyle(
              color: color,
              fontFamily: 'JetBrains Mono',
              fontFamilyFallback: ['Consolas', 'monospace'],
              letterSpacing: 1.3,
              fontSize: 11,
              fontWeight: FontWeight.w700,
            ),
          ),
          Text(
            value,
            style: TextStyle(
              color: color,
              fontSize: 43,
              height: 1,
              fontWeight: FontWeight.w800,
              letterSpacing: -1.5,
            ),
          ),
        ],
      ),
    ),
  );
}

class _SourceKpi extends StatelessWidget {
  const _SourceKpi({required this.counts, required this.available});
  final Map<String, int> counts;
  final bool available;
  @override
  Widget build(BuildContext context) {
    final entries = <(String, String, Color)>[
      ('Suricata', 'SURI', SocColors.native),
      ('Zeek', 'ZEEK', SocColors.zeek),
      ('ProjectDetector', 'PROJECT', SocColors.project),
    ];
    final total = entries.fold<int>(
      0,
      (sum, entry) => sum + (counts[entry.$1] ?? 0),
    );
    return Card(
      child: Container(
        height: 82,
        padding: const EdgeInsets.all(8),
        decoration: BoxDecoration(
          color: SocColors.surface2,
          borderRadius: BorderRadius.circular(18),
          border: Border.all(color: SocColors.borderSecondary),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'SOURCES',
              style: TextStyle(
                color: SocColors.textSecondary,
                fontFamily: 'JetBrains Mono',
                fontFamilyFallback: ['Consolas', 'monospace'],
                fontSize: 10,
                letterSpacing: 1.1,
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 4),
            Expanded(
              child: Row(
                children: [
                  for (var i = 0; i < entries.length; i++) ...[
                    if (i > 0) const SizedBox(width: 7),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        mainAxisAlignment: MainAxisAlignment.spaceBetween,
                        children: [
                          Text(
                            entries[i].$2,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              color: entries[i].$3,
                              fontSize: 8,
                              fontFamily: 'JetBrains Mono',
                              fontFamilyFallback: ['Consolas', 'monospace'],
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                          Text(
                            available ? '${counts[entries[i].$1] ?? 0}' : '—',
                            style: TextStyle(
                              color: entries[i].$3,
                              fontSize: 14,
                              fontFamily: 'JetBrains Mono',
                              fontFamilyFallback: ['Consolas', 'monospace'],
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                          ClipRRect(
                            borderRadius: BorderRadius.circular(4),
                            child: LinearProgressIndicator(
                              value: available && total > 0
                                  ? ((counts[entries[i].$1] ?? 0) / total)
                                        .clamp(0.0, 1.0)
                                  : 0,
                              minHeight: 4,
                              backgroundColor: SocColors.border,
                              valueColor: AlwaysStoppedAnimation(entries[i].$3),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _PipelineStage extends StatelessWidget {
  const _PipelineStage(this.label, {this.caution = false, this.tooltip});
  final String label;
  final bool caution;
  final String? tooltip;
  @override
  Widget build(BuildContext context) {
    final stage = Container(
      margin: const EdgeInsets.only(right: 5),
      padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 8),
      decoration: BoxDecoration(
        color: caution ? SocColors.mediumBackground : SocColors.card,
        border: Border.all(
          color: caution
              ? SocColors.medium.withValues(alpha: .55)
              : SocColors.border,
        ),
        borderRadius: BorderRadius.circular(10),
      ),
      child: Text(
        label,
        style: TextStyle(
          color: caution ? SocColors.medium : SocColors.textPrimary,
          fontFamily: 'JetBrains Mono',
          fontFamilyFallback: ['Consolas', 'monospace'],
          fontSize: 10,
          fontWeight: FontWeight.w700,
        ),
      ),
    );
    return tooltip == null ? stage : Tooltip(message: tooltip!, child: stage);
  }
}

class _PipelineArrow extends StatelessWidget {
  const _PipelineArrow();
  @override
  Widget build(BuildContext context) => const Padding(
    padding: EdgeInsets.only(right: 5),
    child: Icon(Icons.chevron_right, size: 16, color: SocColors.textSecondary),
  );
}
