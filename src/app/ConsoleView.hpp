#pragma once

#include "core/Types.hpp"

#include <cstddef>
#include <ostream>

namespace rampage {

class ConsoleView {
public:
    static void render(const SystemSnapshot& snapshot,
                       std::ostream& out,
                       std::size_t maxRows = 25);
};

} // namespace rampage
