# IL2CPP Runtime Dumper

**Android IL2CPP runtime dumper with an in-app inspector.** It reads runtime data without relying on exported IL2CPP API functions. Root access is required.

> English · [Русский](#русский)

## Features

- Inspect classes, methods, fields, and properties in a running Unity IL2CPP process.
- Generate `dump.cs`.
- View method addresses and available parameter information.
- Use the built-in interface for runtime inspection and debugging.

Some information depends on what the target process has loaded and made available at runtime. Results can vary between games and Unity versions.

For testing, BlueStacks is recommended.

## Requirements

- Android 8.0 or newer (API 26+)
- Root access
- A Unity game built with IL2CPP
- Supported ABI: `arm64-v8a`, `armeabi-v7a`, or `x86_64`

## Build and use

1. Open the project in Android Studio and let Gradle sync.
2. Build and install the Android app. The project uses Android SDK 34, CMake 3.22.1, and Java 17.
3. Grant root access, select a target game in the app, and use **Launch**.
4. Browse the inspector or export a full `dump.cs` from the **Dump** tab.

---

## Русский

**IL2CPP-дампер для Android со встроенным инспектором.** Читает данные во время работы игры без опоры на экспортированные функции IL2CPP API. Требуются root-права.

### Возможности

- Просмотр классов, методов, полей и свойств запущенного Unity IL2CPP-процесса.
- Создание `dump.cs`.
- Просмотр адресов методов и доступной информации об аргументах.
- Встроенные инструменты для исследования и отладки во время работы игры.

Объём доступных данных зависит от того, что игра загрузила в память. Результат может отличаться между играми и версиями Unity.

Для проверки работы рекомендуется BlueStacks.

### Требования

- Android 8.0 или новее (API 26+)
- Root-права
- Игра на Unity IL2CPP
- Архитектура `arm64-v8a`, `armeabi-v7a` или `x86_64`

### Сборка и запуск

1. Откройте проект в Android Studio и дождитесь синхронизации Gradle.
2. Соберите и установите приложение. Для сборки используются Android SDK 34, CMake 3.22.1 и Java 17.
3. Выдайте root-права, выберите игру и нажмите **ЗАПУСК**.
4. Используйте инспектор или сохраните полный `dump.cs` на вкладке **Дамп**.


