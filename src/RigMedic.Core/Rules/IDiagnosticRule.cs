using RigMedic.Core.Models;

namespace RigMedic.Core.Rules;

public interface IDiagnosticRule
{
    IEnumerable<DiagnosticFinding> Evaluate(ScanSnapshot snapshot);
}
