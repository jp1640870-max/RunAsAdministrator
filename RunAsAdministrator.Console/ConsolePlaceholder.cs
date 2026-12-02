namespace RunAsAdministrator.Console
{
    /// <summary>
    /// Marcador de la futura consola administrativa. En Fase 1 la UI sigue en el
    /// host legacy; este proyecto solo fija la frontera Contracts.
    /// </summary>
    public static class ConsolePlaceholder
    {
        public static PolicyDocument EmptyPolicy() => new PolicyDocument();
    }
}
