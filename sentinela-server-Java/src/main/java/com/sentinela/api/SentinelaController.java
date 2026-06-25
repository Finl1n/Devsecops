package com.sentinela.api;

/**
 * Compatibilidade com a estrutura antiga.
 *
 * A API foi reorganizada em controllers separados para ficar mais próxima da
 * arquitetura modular do ZIP original, mas os endpoints continuam expostos
 * pelos novos controllers.
 */
@Deprecated
public final class SentinelaController {
    private SentinelaController() {
    }
}
