import java.nio.file.*;
import java.util.*;
import org.jetbrains.kotlin.com.intellij.openapi.util.Disposer;
import org.jetbrains.kotlin.com.intellij.psi.*;
import org.jetbrains.kotlin.cli.jvm.compiler.*;
import org.jetbrains.kotlin.config.CompilerConfiguration;
import org.jetbrains.kotlin.psi.*;

// Use the Kotlin parser bundled with the project's Gradle distribution.
// No target source is compiled or loaded. Columns use UTF-16 code units.
class KotlinInventory {
    static String kind(PsiElement e) {
        if (e instanceof KtIfExpression) return "if";
        if (e instanceof KtWhenExpression) return "when";
        if (e instanceof KtWhenEntry arm) return arm.isElse() ? "when.else" : "when.arm";
        if (e instanceof KtForExpression) return "for";
        if (e instanceof KtWhileExpression) return "while";
        if (e instanceof KtDoWhileExpression) return "do_while";
        if (e instanceof KtCatchClause) return "catch";
        if (e instanceof KtSafeQualifiedExpression) return "?.";
        if (e instanceof KtBinaryExpression b) {
            var op = b.getOperationReference().getText();
            if (Set.of("&&", "||", "?:").contains(op)) return op;
        }
        if (e instanceof KtBinaryExpressionWithTypeRHS b && b.getOperationReference().getText().equals("as?")) return "as?";
        if (e instanceof KtReturnExpression) return "return";
        if (e instanceof KtContinueExpression) return "continue";
        if (e instanceof KtBreakExpression) return "break";
        if (e instanceof KtThrowExpression) return "throw";
        if (e instanceof PsiErrorElement) return "PARSE_ERROR";
        return null;
    }
    static void walk(PsiElement e, String owner, List<Integer> starts, String file) {
        if ((e instanceof KtClassOrObject || e instanceof KtNamedFunction || e instanceof KtPropertyAccessor)
                && e instanceof KtNamedDeclaration d && d.getName() != null) {
            owner = owner.equals("<file>") ? d.getName() : owner + "." + d.getName();
        }
        String kind = kind(e);
        if (kind != null) {
            int offset = e.getTextRange().getStartOffset();
            if (e instanceof KtBinaryExpression b) offset = b.getOperationReference().getTextOffset();
            if (e instanceof KtSafeQualifiedExpression q) offset = q.getOperationTokenNode().getStartOffset();
            int found = Collections.binarySearch(starts, offset);
            int line = found >= 0 ? found : -found - 2;
            PsiElement condition = e;
            if (e instanceof KtIfExpression i && i.getCondition() != null) condition = i.getCondition();
            if (e instanceof KtWhileExpressionBase w && w.getCondition() != null) condition = w.getCondition();
            if (e instanceof KtForExpression f && f.getLoopRange() != null) condition = f.getLoopRange();
            if (e instanceof KtWhenExpression w && w.getSubjectExpression() != null) condition = w.getSubjectExpression();
            String excerpt = condition.getText();
            if (e instanceof KtWhenEntry arm && arm.getArrow() != null)
                excerpt = excerpt.substring(0, arm.getArrow().getTextOffset() - arm.getTextRange().getStartOffset());
            excerpt = excerpt.replaceAll("\\s+", " ").strip();
            if (excerpt.length() > 160) excerpt = excerpt.substring(0, 159) + "…";
            System.out.printf("%s\t%d\t%d\t%s\t%s\t%s%n", file, line + 1,
                    offset - starts.get(line) + 1, kind, owner, excerpt);
        }
        for (PsiElement child = e.getFirstChild(); child != null; child = child.getNextSibling())
            walk(child, owner, starts, file);
    }
    public static void main(String[] args) throws Exception {
        var disposable = Disposer.newDisposable();
        try {
            var env = KotlinCoreEnvironment.createForProduction(disposable, new CompilerConfiguration(),
                    EnvironmentConfigFiles.JVM_CONFIG_FILES);
            var factory = new KtPsiFactory(env.getProject(), false);
            var root = Path.of(args[0]);
            try (var paths = Files.walk(root)) {
                for (var path : paths.filter(p -> p.toString().endsWith(".kt")).sorted().toList()) {
                    var input = Files.readString(path).replace("\r\n", "\n");
                    if (input.startsWith("\uFEFF")) input = input.substring(1);
                    var starts = new ArrayList<Integer>();
                    starts.add(0);
                    for (int i = 0; i < input.length(); i++) if (input.charAt(i) == '\n') starts.add(i + 1);
                    String name = root.relativize(path).toString().replace('\\', '/');
                    System.out.println(name + "\t0\t0\tFILE\t<file>");
                    walk(factory.createFile(path.getFileName().toString(), input), "<file>", starts, name);
                }
            }
        } finally { Disposer.dispose(disposable); }
    }
}
