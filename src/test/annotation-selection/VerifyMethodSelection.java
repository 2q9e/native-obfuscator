package dev.nativeobfuscator;

public final class VerifyMethodSelection {
    public static void main(String[] args) {
        require(new MethodSelection("Lp/Select;", null).toString()
            .equals("MethodSelection[includeAnnotation=Lp/Select;, excludeAnnotation=null]"));
        require(new MethodSelection("Select", null, true).toString()
            .equals("MethodSelection[includeAnnotation=Select, excludeAnnotation=null, simpleNames=true]"));
        require(new MethodSelection(null, null, true).equals(MethodSelection.NONE));

        for (String valid : new String[] {"Select", "$Select", "Outer$Select", "Sélect", "\uD801\uDC00Mark"})
            require(MethodSelection.simpleName(valid).equals(valid));
        for (String invalid : new String[] {"", "p.Select", "p/Select", "LSelect;", "Select[]", "1Select",
                "Select Mark", "class", "_", "var", "record", "se" + (char)0 + "lect"}) {
            try {
                MethodSelection.simpleName(invalid);
                throw new AssertionError("Accepted invalid annotation name: " + invalid);
            } catch (IllegalArgumentException expected) {
                require(expected.getMessage().contains("simple Java type name"));
            }
        }
    }

    private static void require(boolean value) {
        if (!value) throw new AssertionError("Annotation selection contract changed");
    }
}
