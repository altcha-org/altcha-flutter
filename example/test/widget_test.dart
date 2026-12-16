import 'package:altcha_widget/altcha_widget.dart';
import 'package:altcha_widget_example/main.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('preview app switches locale and theme', (tester) async {
    await tester.pumpWidget(const PreviewApp());

    expect(find.byType(AltchaWidget), findsOneWidget);
    expect(find.text('I\'m not a robot'), findsOneWidget);

    await tester.tap(find.byType(DropdownButton<Locale>));
    await tester.pumpAndSettle();
    await tester.tap(find.text('DE').last);
    await tester.pumpAndSettle();

    expect(find.text('Ich bin kein Roboter'), findsOneWidget);

    BuildContext altchaContext() => tester.element(find.byType(AltchaWidget));
    expect(Theme.of(altchaContext()).brightness, Brightness.dark);

    await tester.tap(find.text('Switch to Light Mode'));
    await tester.pumpAndSettle();

    expect(find.text('Switch to Dark Mode'), findsOneWidget);
    expect(Theme.of(altchaContext()).brightness, Brightness.light);
  });
}
