# RAMpage

Hey! This is **RAMpage** — a Windows Task Manager I'm building in C++17 just for fun and to learn how Windows works under the hood. Later on it's going to turn running apps into little pixel-art monsters in a cool retro-futuristic safari (with dark carbon backgrounds, acid green branding, and electric cyan stats), so instead of boring lists you get to watch your PC like a mini game.

## Where it's at right now

Right now it's **Phase 1** — just the console version so I can make sure the real process data works before adding graphics.

It already:
- reads real running Windows processes, RAM, and CPU usage
- caches app info and updates in the background without freezing
- sorts apps into 4 safety levels (`Critical`, `Protected`, `Uncertain`, `Normal`) so nothing important gets messed with
- keeps process killing **turned off** in the normal demo (safety first!)
- has its own tests so I know the math and safety checks actually work

No Raylib, ImGui, or sounds yet — that comes next!

## How to build & run it (Windows)

### Using MSYS2 + Ninja (this is what worked for me!)

1. Install **MSYS2**:
   ```powershell
   winget install MSYS2.MSYS2
   ```
2. Open **MSYS2 UCRT64** from the Start Menu and grab GCC, CMake, and Ninja:
   ```bash
   pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-ninja
   ```
3. In PowerShell, tell it to use MSYS2 first (so it doesn't accidentally grab an old MinGW):
   ```powershell
   $env:PATH = "C:\msys64\ucrt64\bin;$env:PATH"
   g++ --version   # make sure it's NOT 6.3.0!
   ```
4. Build, test, and run:
   ```powershell
   Remove-Item -Recurse -Force build -ErrorAction SilentlyContinue
   cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
   cmake --build build
   ctest --test-dir build --output-on-failure
   .\build\RAMpage.exe --once
   ```

If you want a **Release** build too:
```powershell
cmake -S . -B build-release -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-release
.\build-release\RAMpage.exe --once
```

### Using Visual Studio 2022 (if you have it)

Make sure **Desktop development with C++** is checked in the installer, then:
```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Debug
ctest --test-dir build -C Debug --output-on-failure
.\build\Debug\RAMpage.exe --once
```

### Flags you can pass

```powershell
.\build\RAMpage.exe                           # live view (type q + Enter or Ctrl+C to quit)
.\build\RAMpage.exe --once                    # grab one snapshot and exit
.\build\RAMpage.exe --samples 3 --interval 500
.\build\RAMpage.exe --help
```

## Stuff that tripped me up (so you don't get stuck too!)

- **`'nmake' '-?' failed` / `CMAKE_CXX_COMPILER not set`:** CMake couldn't find Visual Studio and tried using NMake instead. Delete `build/` and use the MSYS2 + Ninja commands above (or install Visual Studio Build Tools).
- **`fatal error: optional: No such file or directory`:** Your compiler is way too old for C++17 (my old MinGW was GCC 6.3.0 from 2016!). Install MSYS2 UCRT64 GCC or Visual Studio 2022.
- **`g++ --version` still says `6.3.0`:** PowerShell is still seeing your old MinGW folder first. Run `$env:PATH = "C:\msys64\ucrt64\bin;$env:PATH"` in PowerShell, or move `C:\msys64\ucrt64\bin` above the old MinGW folder in Windows Environment Variables.

## Note

This is my personal learning & open-source project. If you spot something cool to improve or find a bug, feel free to say hi!