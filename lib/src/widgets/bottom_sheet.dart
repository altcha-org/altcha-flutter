import 'package:flutter/foundation.dart' show SynchronousFuture;
import 'package:material_ui/material_ui.dart';

/// Shows a modal bottom sheet like [showModalBottomSheet] (with
/// `isScrollControlled: true`), but also works when no [MaterialLocalizations]
/// of `package:material_ui` are registered.
///
/// Apps that still use `package:flutter/material.dart` only register that
/// library's `MaterialLocalizations`, a distinct class that
/// `package:material_ui` can't find. [showModalBottomSheet] then fails with
/// "No MaterialLocalizations found" (a null check error in release builds), so
/// the sheet falls back to the localizations of `package:material_ui` instead.
Future<T?> showAltchaModalBottomSheet<T>({
  required BuildContext context,
  required WidgetBuilder builder,
  ShapeBorder? shape,
}) {
  final navigator = Navigator.of(context);
  final theme = Theme.of(context);
  final localizations =
      Localizations.of<MaterialLocalizations>(context, MaterialLocalizations) ??
      const DefaultMaterialLocalizations();
  return navigator.push(
    _AltchaModalBottomSheetRoute<T>(
      builder: builder,
      capturedThemes: InheritedTheme.capture(
        from: context,
        to: navigator.context,
      ),
      isScrollControlled: true,
      barrierLabel: localizations.scrimLabel,
      barrierOnTapHint: localizations.scrimOnTapHint(
        localizations.bottomSheetLabel,
      ),
      shape: shape,
      modalBarrierColor:
          theme.bottomSheetTheme.modalBarrierColor ??
          (theme.useMaterial3
              ? theme.colorScheme.scrim.withValues(alpha: 0.32)
              : Colors.black54),
    ),
  );
}

class _AltchaModalBottomSheetRoute<T> extends ModalBottomSheetRoute<T> {
  _AltchaModalBottomSheetRoute({
    required super.builder,
    required super.capturedThemes,
    required super.isScrollControlled,
    required super.barrierLabel,
    required super.barrierOnTapHint,
    required super.modalBarrierColor,
    super.shape,
  });

  @override
  Widget buildPage(
    BuildContext context,
    Animation<double> animation,
    Animation<double> secondaryAnimation,
  ) {
    final page = super.buildPage(context, animation, secondaryAnimation);
    if (Localizations.of<MaterialLocalizations>(
          context,
          MaterialLocalizations,
        ) !=
        null) {
      return page;
    }
    return Localizations.override(
      context: context,
      delegates: const [
        GlobalMaterialLocalizations.delegate,
        _DefaultMaterialLocalizationsDelegate(),
      ],
      child: page,
    );
  }
}

/// English [MaterialLocalizations] for the locales that
/// [GlobalMaterialLocalizations] doesn't support
/// ([DefaultMaterialLocalizations.delegate] only supports `en`).
class _DefaultMaterialLocalizationsDelegate
    extends LocalizationsDelegate<MaterialLocalizations> {
  const _DefaultMaterialLocalizationsDelegate();

  @override
  bool isSupported(Locale locale) => true;

  @override
  Future<MaterialLocalizations> load(Locale locale) =>
      SynchronousFuture(const DefaultMaterialLocalizations());

  @override
  bool shouldReload(_DefaultMaterialLocalizationsDelegate old) => false;
}
