pub mod detect_sql_injection;
pub mod detect_sql_injection_test;

pub mod helpers;

pub mod is_common_sql_string;
pub mod is_common_sql_string_test;

mod is_backtick_terminated_identifier;
mod is_safely_escaped_user_input;

mod is_safe_newline_separated_list;

pub mod tokenize_query;
pub mod tokenize_query_test;

pub mod filter_for_comment_tokens;

pub mod have_comments_changed;
pub mod have_comments_changed_test;
