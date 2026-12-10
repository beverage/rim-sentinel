// Empty stand-ins named like the entry types of in-process script hosts. See the csproj.

namespace System.Management.Automation { public sealed class PowerShell { public static PowerShell Create() => null; public PowerShell AddScript(string script) => this; } }
namespace IronPython.Hosting { public static class Python { public static object CreateEngine() => null; } }
namespace IronRuby { public static class Ruby { public static object CreateEngine() => null; } }
namespace Microsoft.Scripting.Hosting { public sealed class ScriptEngine { public object Execute(string code) => null; } }
namespace Jint { public sealed class Engine { public Engine Execute(string code) => this; } }
namespace Microsoft.ClearScript.V8 { public sealed class V8ScriptEngine { public object Evaluate(string code) => null; } }
namespace MoonSharp.Interpreter { public sealed class Script { public object DoString(string code) => null; } }
namespace Mono.CSharp { public sealed class Evaluator { public object Evaluate(string code) => null; } }
namespace Python.Runtime { public static class PythonEngine { public static void Exec(string code) { } } }
namespace Microsoft.JScript { public static class Eval { public static object JScriptEvaluate(object source, object engine) => null; } }
