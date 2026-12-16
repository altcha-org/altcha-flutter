// ignore_for_file: deprecated_member_use
import 'package:altcha_widget/altcha_widget.dart';
import 'package:altcha_widget/src/widgets/bottom_sheet.dart';
import 'package:altcha_widget/src/widgets/code_challenge.dart';
import 'package:flutter/material.dart' as legacy;
import 'package:flutter_localizations/flutter_localizations.dart' as legacy;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

const _png =
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=';

// Same as AltchaWidget._requestCodeVerification.
Future<String?> _showCodeChallenge(BuildContext context) {
  return showAltchaModalBottomSheet<String>(
    context: context,
    builder: (context) => AltchaCodeChallengeWidget(
      imageBase64: _png,
      audioUrl: null,
      onSubmit: (code) => Navigator.of(context).pop(code),
      onCancel: () => Navigator.of(context).pop(),
      onReload: () {},
    ),
  );
}

Widget _capture(void Function(BuildContext) onContext) {
  return Builder(
    builder: (context) {
      onContext(context);
      return const SizedBox();
    },
  );
}

Future<void> _submitCode(WidgetTester tester, String verifyLabel) async {
  await tester.enterText(find.byKey(const Key('code_input')), '1234');
  await tester.tap(find.text(verifyLabel));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('code challenge uses the theme of a material_ui app', (
    tester,
  ) async {
    late BuildContext context;
    final colorScheme = ColorScheme.fromSeed(
      seedColor: const Color(0xFFB00020),
      brightness: Brightness.dark,
    );
    await tester.pumpWidget(
      MaterialApp(
        localizationsDelegates: GlobalMaterialLocalizations.delegates,
        theme: ThemeData(colorScheme: colorScheme),
        home: Scaffold(body: _capture((c) => context = c)),
      ),
    );

    final result = _showCodeChallenge(context);
    await tester.pumpAndSettle();

    final sheetContext = tester.element(find.byType(AltchaCodeChallengeWidget));
    expect(Theme.of(sheetContext).colorScheme, colorScheme);

    await _submitCode(tester, 'Verify');
    expect(await result, '1234');
  });

  testWidgets('code challenge works in an app that uses the legacy library', (
    tester,
  ) async {
    late BuildContext context;
    await tester.pumpWidget(
      legacy.MaterialApp(
        locale: const Locale('de'),
        supportedLocales: const [Locale('en'), Locale('de')],
        localizationsDelegates: const [
          AltchaLocalizationsDelegate(),
          legacy.GlobalMaterialLocalizations.delegate,
          legacy.GlobalCupertinoLocalizations.delegate,
          legacy.GlobalWidgetsLocalizations.delegate,
        ],
        home: legacy.Scaffold(body: _capture((c) => context = c)),
      ),
    );

    final result = _showCodeChallenge(context);
    await tester.pumpAndSettle();

    // The app's delegates still apply inside the sheet.
    await _submitCode(tester, 'Verifizieren');
    expect(await result, '1234');
  });
}
